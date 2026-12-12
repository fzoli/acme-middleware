#!/bin/sh
# Fetches the certificate of a registered CSR from the middleware (POST /cert) and installs it when it
# changed. For hosts without an ACME client (and instead of certbot certonly --csr, which never renews).
#
#   fetch-cert.sh -u https://acme.example.com -c /etc/ssl/site.csr -o /etc/ssl/site.crt [-k API_KEY] [-x 'systemctl reload nginx']
#
# Run it daily (cron / systemd timer): the middleware serves from its cache, the CA is not contacted.
set -eu

url= csr= out= key="${ACME_MIDDLEWARE_API_KEY:-}" hook=
while getopts u:c:o:k:x: opt; do
	case $opt in
	u) url=$OPTARG ;;
	c) csr=$OPTARG ;;
	o) out=$OPTARG ;;
	k) key=$OPTARG ;;
	x) hook=$OPTARG ;;
	*) exit 2 ;;
	esac
done
[ -n "$url" ] && [ -n "$csr" ] && [ -n "$out" ] || { echo "usage: $0 -u URL -c CSR -o OUT [-k API_KEY] [-x HOOK]" >&2; exit 2; }

tmp=$(mktemp "$(dirname "$out")/.fetch-cert.XXXXXX")
trap 'rm -f "$tmp"' EXIT

set -- -sS --fail-with-body --max-time 300 -H 'Content-Type: application/pkcs10' --data-binary "@$csr"
[ -n "$key" ] && set -- "$@" -H "Authorization: Bearer $key"
curl "$@" -o "$tmp" "${url%/}/cert"

grep -q 'BEGIN CERTIFICATE' "$tmp" || { echo "no certificate in the response" >&2; exit 1; }
if [ -f "$out" ] && cmp -s "$tmp" "$out"; then
	exit 0
fi
chmod 0644 "$tmp"
mv -f "$tmp" "$out"
echo "certificate updated: $out"
if [ -n "$hook" ]; then
	sh -c "$hook"
fi
