#!/usr/bin/env bash
# Development only. Do not use these keys for a production service.
set -euo pipefail
umask 077
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/certs}"
if [[ -e "$out" ]]; then
  printf 'Refusing to overwrite existing path: %s\n' "$out" >&2
  exit 1
fi
mkdir -p -- "$out"
cd -- "$out"
for purpose in server client; do
  openssl req -new -x509 -newkey rsa:2048 -nodes -sha256 -days 14 \
    -subj "/CN=HTTPS Plus development $purpose CA" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$purpose-ca.key" -out "$purpose-ca.pem"
done
cat > server.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1
EXT
cat > client.ext <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EXT
leaf() {
  local name="$1" ca="$2" ext="$3"
  openssl req -new -newkey rsa:2048 -nodes -sha256 -subj "/CN=$name" \
    -keyout "$name.key" -out "$name.csr"
  openssl x509 -req -in "$name.csr" -CA "$ca-ca.pem" -CAkey "$ca-ca.key" \
    -CAcreateserial -days 7 -sha256 -extfile "$ext" -out "$name.pem"
}
leaf server server server.ext
leaf client client client.ext
leaf rogue-client server client.ext
openssl verify -CAfile server-ca.pem -purpose sslserver -verify_hostname localhost server.pem
openssl verify -CAfile client-ca.pem -purpose sslclient client.pem
chmod 600 -- *.key
rm -- *.csr *.ext *.srl
printf 'Local test PKI created in %s. Keep keys private; never commit them.\n' "$out"
