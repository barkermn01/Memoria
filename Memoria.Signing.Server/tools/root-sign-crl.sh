#!/bin/sh
# Rare OFFLINE operation: re-issue the Root CRL (optionally revoking an Issuing CA) with the passphrase-protected Root key.
# Runs INSIDE the signing container image; started ONLY by tools/root-sign-crl.ps1.
# Mounts: /pki (rw: root.crt.pem, root.crl.pem, root-ca-db/), /rootkey (ro: the encrypted Root key), /revoke (ro, optional: cert to revoke).
# Env: ROOT_PASS, ROOT_KEY_NAME, optional REVOKE_FILE (file name in /revoke) and REVOKE_REASON (default keyCompromise).
set -eu
: "${ROOT_PASS:?ROOT_PASS must be set}"
: "${ROOT_KEY_NAME:?ROOT_KEY_NAME must be set}"
case "$ROOT_KEY_NAME" in */*|*..*) echo "bad ROOT_KEY_NAME" >&2; exit 2;; esac
umask 077
cd /tmp
rm -rf work && mkdir work && cd work

openssl pkey -in "/rootkey/$ROOT_KEY_NAME" -passin env:ROOT_PASS -out root.key.pem
openssl pkey -in root.key.pem -pubout > key.pub
openssl x509 -in /pki/root.crt.pem -noout -pubkey > cert.pub
cmp -s key.pub cert.pub || { echo "Root key does not match /pki/root.crt.pem (wrong key file or passphrase)" >&2; exit 1; }

[ -f /pki/root-ca-db/index.txt ] && [ -f /pki/root-ca-db/crlnumber ] || { echo "pki/production/root-ca-db is missing (it is created by the ceremony)" >&2; exit 1; }
mkdir rootca
cp /pki/root-ca-db/index.txt /pki/root-ca-db/index.txt.attr /pki/root-ca-db/crlnumber rootca/
cat > rootca.cnf <<EOF
[ca]
default_ca = CA_default
[CA_default]
database = $PWD/rootca/index.txt
crlnumber = $PWD/rootca/crlnumber
certificate = /pki/root.crt.pem
private_key = $PWD/root.key.pem
default_md = sha256
default_crl_days = 3650
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid:always
EOF

if [ -n "${REVOKE_FILE:-}" ]; then
  case "$REVOKE_FILE" in */*|*..*) echo "bad REVOKE_FILE" >&2; exit 2;; esac
  # Only an Issuing CA directly under this Root may be revoked here.
  openssl verify -CAfile /pki/root.crt.pem "/revoke/$REVOKE_FILE" >/dev/null || { echo "that certificate is not signed by this Root" >&2; exit 1; }
  openssl ca -batch -config rootca.cnf -revoke "/revoke/$REVOKE_FILE" -crl_reason "${REVOKE_REASON:-keyCompromise}"
fi
openssl ca -batch -config rootca.cnf -gencrl -out root.crl.pem
openssl crl -in root.crl.pem -noout -verify -CAfile /pki/root.crt.pem
openssl crl -in root.crl.pem -noout -crlnumber -nextupdate

cp root.crl.pem /pki/root.crl.pem
cp rootca/index.txt rootca/index.txt.attr rootca/crlnumber /pki/root-ca-db/
chmod 755 /pki/root-ca-db
chmod 644 /pki/root.crl.pem /pki/root-ca-db/*
echo "Root CRL re-issued."
