#!/bin/sh
# Fetches the certificate of the demo key from the quick start middleware (POST /cert) and shows it.
# The first call issues it from Pebble (a few seconds), the next ones are served from the cache.
set -eu
cd "$(dirname "$0")"

curl -sS --fail-with-body --max-time 120 \
	-H 'Content-Type: application/x-pem-file' \
	-H 'Authorization: Bearer ZGVtby1rZXktZG8tbm90LXVzZS1pbi1wcm9kdWN0aW9u' \
	--data-binary @data/csr/example-com.pem \
	-o example-com.crt \
	"http://localhost:${PORT:-8080}/cert"

openssl x509 -in example-com.crt -noout -subject -issuer -ext subjectAltName -enddate
# The certificate belongs to the fixed key: same public key as the CSR.
if [ "$(openssl x509 -in example-com.crt -noout -pubkey)" = "$(openssl req -in data/csr/example-com.pem -noout -pubkey)" ]; then
	echo "public key matches data/example-com.key"
else
	echo "error: the certificate's public key does not match the CSR" >&2
	exit 1
fi
