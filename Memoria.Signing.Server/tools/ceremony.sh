#!/bin/sh
# PRODUCTION key ceremony. Runs INSIDE the signing container image (OpenSSL from the image; nothing is generated with host tools).
# Started ONLY by tools/pki-ceremony.ps1 (never run this by hand).
#
# Mounts (all chosen by the PowerShell wrapper):
#   /pki      rw  public output: root.crt.pem, issuing.crt.pem, root.crl.pem, root-ca-db/ (Root CRL bookkeeping: serials + dates only)
#   /rootkey  rw  directory that receives the PASSPHRASE-ENCRYPTED Root private key (the user's offline medium)
#   /secrets  rw  temp dir (host %TEMP%, deleted by the wrapper right after): issuing.key.pem + staff-ca-kek.b64 for the signing Worker
# Env (names only on the docker command line, values never logged):
#   PKI_BASE_URL (required)   baked into the Issuing CA's AIA / CDP extensions
#   ROOT_PASS    (required)   passphrase that encrypts the Root key
#   ROOT_KEY_NAME (required)  file name of the encrypted Root key inside /rootkey
#
# 4-tier PKI: Root -> Issuing CA -> Staff CA -> Author. ECDSA P-256 / SHA-256.
# The Root signs ONLY the Issuing CA and the Root CRL. The unencrypted Root key exists only in this container's /tmp (gone with --rm).
set -eu

: "${PKI_BASE_URL:?PKI_BASE_URL must be set}"
: "${ROOT_PASS:?ROOT_PASS must be set}"
: "${ROOT_KEY_NAME:?ROOT_KEY_NAME must be set}"
PKI_BASE_URL="${PKI_BASE_URL%/}"
case "$ROOT_KEY_NAME" in */*|*..*) echo "bad ROOT_KEY_NAME" >&2; exit 2;; esac

umask 077
cd /tmp
rm -rf work && mkdir work && cd work
openssl version

# --- Root (pathlen:2). 50 years. ------------------------------------------------------------------------------------------------
openssl ecparam -name prime256v1 -genkey -noout -out root.key.pem
cat > root.cnf <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = Memoria Root CA
O = Memoria
[v3]
basicConstraints = critical, CA:TRUE, pathlen:2
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
openssl req -new -x509 -key root.key.pem -sha256 -days 18250 -config root.cnf -out root.crt.pem

# --- Issuing CA 1 (pathlen:1: it may only issue staff CAs). 40 years. -------------------------------------------------------------
openssl ecparam -name prime256v1 -genkey -noout -out issuing.key.pem
openssl req -new -key issuing.key.pem -sha256 -subj "/CN=Memoria Issuing CA 1/O=Memoria" -out issuing.csr
cat > issuing.ext <<EOF
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
authorityInfoAccess = caIssuers;URI:$PKI_BASE_URL/pki/root.crt
crlDistributionPoints = URI:$PKI_BASE_URL/crl/root.crl
EOF
openssl x509 -req -in issuing.csr -CA root.crt.pem -CAkey root.key.pem -set_serial 0x$(openssl rand -hex 8) \
  -days 14600 -sha256 -extfile issuing.ext -out issuing.crt.pem

# --- Initial (empty) Root CRL. The bookkeeping directory lets tools/root-sign-crl.ps1 later add revocations and bump crlnumber. -----
mkdir rootca && : > rootca/index.txt && echo "unique_subject = no" > rootca/index.txt.attr && echo 01 > rootca/crlnumber
cat > rootca.cnf <<EOF
[ca]
default_ca = CA_default
[CA_default]
database = $PWD/rootca/index.txt
crlnumber = $PWD/rootca/crlnumber
certificate = $PWD/root.crt.pem
private_key = $PWD/root.key.pem
default_md = sha256
default_crl_days = 3650
crl_extensions = crl_ext
[crl_ext]
authorityKeyIdentifier = keyid:always
EOF
openssl ca -batch -config rootca.cnf -gencrl -out root.crl.pem

# --- Encrypt the Root key (PKCS#8, AES-256-CBC, PBKDF2-HMAC-SHA256, 600k iterations). The plaintext key never leaves /tmp. ---------
openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256 -iter 600000 -in root.key.pem -out root.key.enc.pem -passout env:ROOT_PASS

# --- Staff CA key-encryption key for the signing Worker's Durable Object (32 random bytes, base64) ----------------------------------
openssl rand -base64 32 | tr -d '\n' > staff-ca-kek.b64

# --- Self-checks before anything is written out -------------------------------------------------------------------------------------
openssl verify -CAfile root.crt.pem issuing.crt.pem
openssl crl -in root.crl.pem -noout -verify -CAfile root.crt.pem
openssl x509 -in root.crt.pem -noout -ext basicConstraints | grep -q 'pathlen:2'
openssl x509 -in issuing.crt.pem -noout -ext basicConstraints | grep -q 'pathlen:1'
# The encrypted key must decrypt with the passphrase and match the Root certificate.
openssl pkey -in root.key.enc.pem -passin env:ROOT_PASS -pubout > root.pub.from-key
openssl x509 -in root.crt.pem -noout -pubkey > root.pub.from-cert
cmp -s root.pub.from-key root.pub.from-cert || { echo "encrypted Root key does not match the Root certificate" >&2; exit 1; }
if grep -q 'BEGIN EC PRIVATE KEY\|BEGIN PRIVATE KEY' root.key.enc.pem; then echo "Root key is not encrypted" >&2; exit 1; fi

# --- Write outputs --------------------------------------------------------------------------------------------------------------------
cp root.key.enc.pem "/rootkey/$ROOT_KEY_NAME"
cp issuing.key.pem staff-ca-kek.b64 /secrets/
cp root.crt.pem issuing.crt.pem root.crl.pem /pki/
mkdir -p /pki/root-ca-db && cp rootca/index.txt rootca/index.txt.attr rootca/crlnumber /pki/root-ca-db/
chmod 755 /pki/root-ca-db
chmod 644 /pki/*.pem /pki/root-ca-db/*
echo "Ceremony complete."
