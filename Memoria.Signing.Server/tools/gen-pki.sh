#!/bin/sh
# Runs INSIDE the signing container image (OpenSSL from the image; nothing is generated on the host).
# Generates the one-time TEST Root and ONE test Issuing CA. ECDSA P-256 / SHA-256.
#   /keys  (host: Memoria.Signing.Server/keys, gitignored)  <- root.key.pem, issuing.key.pem
#   /pki   (host: Memoria.Signing.Server/pki,  committed)   <- root.crt.pem, issuing.crt.pem, root.crl.pem (public only)
# TEST ONLY. These are throwaway keys and must never be used to sign anything real.
set -eu

umask 077
cd /tmp
rm -rf work && mkdir work && cd work

openssl version

# --- Root --------------------------------------------------------------------------------------
openssl ecparam -name prime256v1 -genkey -noout -out root.key.pem
openssl req -new -x509 -key root.key.pem -sha256 -days 18250 \
  -subj "/CN=Memoria TEST Root CA (not for production)" -extensions v3 \
  -config /dev/stdin -out root.crt.pem <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3
prompt = no
[dn]
CN = x
[v3]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF

# --- Issuing CA (signed by Root) ---------------------------------------------------------------
openssl ecparam -name prime256v1 -genkey -noout -out issuing.key.pem
openssl req -new -key issuing.key.pem -sha256 -subj "/CN=Memoria TEST Issuing CA 1 (not for production)" -out issuing.csr
cat > issuing.ext <<'EOF'
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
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

# --- Self-check --------------------------------------------------------------------------------
openssl verify -CAfile root.crt.pem issuing.crt.pem
openssl crl -in root.crl.pem -noout -verify -CAfile root.crt.pem

mkdir -p /keys /pki
cp root.key.pem issuing.key.pem /keys/
cp root.crt.pem issuing.crt.pem root.crl.pem /pki/
chmod 644 /pki/*.pem
echo "PKI generated."
