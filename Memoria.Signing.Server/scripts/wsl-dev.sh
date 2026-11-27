#!/bin/bash
# Runs the Worker locally INSIDE WSL2 (wrangler does not support Containers in local dev on native Windows).
# Syncs this folder to a WSL-native copy (~/memoria-signing-poc) so Linux node_modules / workerd binaries never
# overwrite the Windows install, then:
#   wsl-dev.sh install   npm ci + tsc --noEmit
#   wsl-dev.sh migrate   apply D1 migrations to the local simulator
#   wsl-dev.sh dev       wrangler dev on 0.0.0.0:8787 (reachable from Windows as http://localhost:8787)
# Requires: Node >= 22.12 via nvm in WSL, Docker Desktop with WSL integration, a WSL kernel with xt_socket
# (WSL >= 3.0 / kernel 6.x; the 5.15 kernel lacks it and the Containers egress sidecar fails).
# Run from PowerShell:  wsl -d Ubuntu -- bash /mnt/d/code/Memoria-signing-poc/Memoria.Signing.Server/scripts/wsl-dev.sh dev
set -e
# HOME can arrive as a mangled Windows path when launched via `wsl --`; use the Linux account's home.
export HOME="$(getent passwd "$(id -un)" | cut -d: -f6)"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
. "$NVM_DIR/nvm.sh" >/dev/null
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DST="$HOME/memoria-signing-poc"
mkdir -p "$DST"
# keys/ is never copied: the container receives the Issuing CA key from signing-worker/.dev.vars only.
rsync -a --delete --exclude node_modules --exclude .wrangler --exclude keys "$SRC"/ "$DST"/
cd "$DST"
case "$1" in
  install) npm ci --no-audit --no-fund && npm test && echo "isolation check + typecheck OK" ;;
  migrate) npx wrangler d1 migrations apply memoria-signing --local ;;
  # Two Workers in one session: API Worker (primary, :8787) + internal signing Worker (reached only via service binding).
  dev) exec npx wrangler dev -c wrangler.jsonc -c signing-worker/wrangler.jsonc --ip 0.0.0.0 --port 8787 ;;
  *) echo "usage: $0 install|migrate|dev"; exit 2 ;;
esac
