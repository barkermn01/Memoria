#!/bin/sh
# Runs INSIDE the signing container image (OpenSSL from the image; nothing is generated on the host).
# Generates the one-time TEST Root and ONE test Issuing CA (4-tier PKI: Root -> Issuing CA -> Staff CA -> Author).
# ECDSA P-256 / SHA-256.
#   /keys  (host: Memoria.Signing.Server/keys, gitignored)  <- root.key.pem, issuing.key.pem, staff-ca-kek.b64
#   /pki   (host: Memoria.Signing.Server/pki,  committed)   <- root.crt.pem, issuing.crt.pem, root.crl.pem (public only)
# Env: PKI_BASE_URL (required) - baked into the Issuing CA's AIA / CDP extensions.
# TEST ONLY. These are throwaway keys and must never be used to sign anything real.
set -eu

: "${PKI_BASE_URL:?PKI_BASE_URL must be set}"
PKI_BASE_URL="${PKI_BASE_URL%/}"

umask 077
cd /tmp
rm -rf work && mkdir work && cd work

openssl version

# --- Root (pathlen:2 = Issuing CA, Staff CA, then authors). Used ONLY to sign the Issuing CA and the Root CRL. -----------------
openssl ecparam -name prime256v1 -genkey -noout -out root.key.pem
cat > root.cnf <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = Memoria TEST Root CA
O = Memoria (TEST - not for production)
[v3]
basicConstraints = critical, CA:TRUE, pathlen:2
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
openssl req -new -x509 -key root.key.pem -sha256 -days 18250 -config root.cnf -out root.crt.pem

# --- Issuing CA (signed by Root; pathlen:1 = it may only issue staff CAs) ----------------------------------------------------
openssl ecparam -name prime256v1 -genkey -noout -out issuing.key.pem
openssl req -new -key issuing.key.pem -sha256 -subj "/CN=Memoria TEST Issuing CA 1/O=Memoria (TEST - not for production)" -out issuing.csr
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

# --- Root CRL (empty). Root signing is rarely invoked: the CRL is produced here, once, and published
# by the Worker as a static document. Regenerate with this script if an Issuing CA ever needs revoking.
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

# --- Key-encryption key for the staff CA keys held by the signing Worker's Durable Object (32 random bytes, base64) ------
openssl rand -base64 32 | tr -d '\n' > staff-ca-kek.b64

# --- Self-check --------------------------------------------------------------------------------
openssl verify -CAfile root.crt.pem issuing.crt.pem
openssl crl -in root.crl.pem -noout -verify -CAfile root.crt.pem
openssl x509 -in root.crt.pem -noout -ext basicConstraints | grep -q 'pathlen:2'
openssl x509 -in issuing.crt.pem -noout -ext basicConstraints | grep -q 'pathlen:1'

mkdir -p /keys /pki
cp root.key.pem issuing.key.pem staff-ca-kek.b64 /keys/
cp root.crt.pem issuing.crt.pem root.crl.pem /pki/
chmod 644 /pki/*.pem
echo "PKI generated."
