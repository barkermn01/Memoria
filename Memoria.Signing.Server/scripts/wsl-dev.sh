#!/bin/bash
# Runs the Worker locally INSIDE WSL2 (wrangler does not support Containers in local dev on native Windows).
# Syncs this folder to a WSL-native copy (~/memoria-signing-poc) so Linux node_modules / workerd binaries never
# overwrite the Windows install, then:
#   wsl-dev.sh install   npm ci + tsc --noEmit
#   wsl-dev.sh migrate   apply D1 migrations to the local simulator
#   wsl-dev.sh dev       wrangler dev on 0.0.0.0:8787 (reachable from Windows as http://localhost:8787)
# Requires: Node >= 22.12 via nvm in WSL, Docker Desktop with WSL integration, a WSL kernel with xt_socket
# (WSL >= 3.0 / kernel 6.x; the 5.15 kernel lacks it and the Containers egress sidecar fails).
# Run from PowerShell (in Memoria.Signing.Server): see README "Running locally" ($s = this script's WSL path), then
#   wsl -d Ubuntu -- bash $s dev
#   wsl-dev.sh stop        stop wrangler/workerd (keeps local state)
#   wsl-dev.sh reset       stop + delete local D1/KV/email state of the WSL copy
#   wsl-dev.sh last-email [N]  print the N newest simulated emails (default 1)
# Windows users: use the PowerShell wrappers start-server.ps1 / stop-server.ps1 / reset-server.ps1 / last-email.ps1.
set -e
# HOME can arrive as a mangled Windows path when launched via `wsl --`; use the Linux account's home.
export HOME="$(getent passwd "$(id -un)" | cut -d: -f6)"
DST="$HOME/memoria-signing-poc"
# Commands that must not sync or need node.
case "$1" in
  stop) pkill -f 'wrangler dev' || true; pkill -f workerd || true; exit 0 ;;
  reset) pkill -f 'wrangler dev' || true; pkill -f workerd || true; sleep 2; rm -rf "$DST/.wrangler"; echo "local state deleted"; exit 0 ;;
  last-email)
    n="${2:-1}"
    files=$(ls -t "$DST"/.wrangler/tmp/email/*/email-text/*.txt 2>/dev/null | head -n "$n" || true)
    [ -z "$files" ] && { echo "NO_EMAIL"; exit 0; }
    for f in $files; do echo "--- $f"; cat "$f"; echo; done
    exit 0 ;;
esac
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
. "$NVM_DIR/nvm.sh" >/dev/null
SRC="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$DST"
# keys/ is never copied: the container receives the Issuing CA key from signing-worker/.dev.vars only.
rsync -a --delete --exclude node_modules --exclude .wrangler --exclude keys "$SRC"/ "$DST"/
cd "$DST"
case "$1" in
  install) npm ci --no-audit --no-fund && npm test && echo "isolation check + typecheck OK" ;;
  migrate) npx wrangler d1 migrations apply memoria-signing --local ;;
  # Two Workers in one session: API Worker (primary, :8787) + internal signing Worker (reached only via service binding).
  dev) exec npx wrangler dev -c wrangler.jsonc -c signing-worker/wrangler.jsonc --ip 0.0.0.0 --port 8787 ;;
  # Same, plus the AUTOMATED-E2E-ONLY stubs (dev-login bypass + KV mailbox). Used by run-e2e.ps1 / smoke.ps1; never for manual testing.
  dev-e2e) exec npx wrangler dev -c wrangler.jsonc -c signing-worker/wrangler.jsonc --ip 0.0.0.0 --port 8787 --var DEV_STUB:1 --var E2E_STUB_EMAIL:1 ;;
  *) echo "usage: $0 install|migrate|dev|dev-e2e|stop|reset|last-email [N]"; exit 2 ;;
esac
