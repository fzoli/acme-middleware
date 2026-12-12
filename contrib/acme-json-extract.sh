#!/bin/sh
# Extracts a certificate and its key from Traefik's acme.json and installs them when they changed
# (e.g. for MediaMTX, which cannot use ACME itself). Generic: where to put the files, what to run.
#
#   acme-json-extract.sh -f /store/acme.json -r <resolver> -d '*.example.com' \
#       -c /certs/server.crt -k /certs/server.key [-x 'docker restart mediamtx']
#
# Needs jq and base64. acme.json is 0600 root: run as root or with read access to it.
set -eu

file= resolver= domain= certout= keyout= hook=
while getopts f:r:d:c:k:x: opt; do
	case $opt in
	f) file=$OPTARG ;;
	r) resolver=$OPTARG ;;
	d) domain=$OPTARG ;;
	c) certout=$OPTARG ;;
	k) keyout=$OPTARG ;;
	x) hook=$OPTARG ;;
	*) exit 2 ;;
	esac
done
[ -n "$file" ] && [ -n "$resolver" ] && [ -n "$domain" ] && [ -n "$certout" ] && [ -n "$keyout" ] ||
	{ echo "usage: $0 -f ACME_JSON -r RESOLVER -d MAIN_DOMAIN -c CERT_OUT -k KEY_OUT [-x HOOK]" >&2; exit 2; }

entry() {
	jq -er --arg r "$resolver" --arg d "$domain" \
		'[.[$r].Certificates[] | select(.domain.main == $d)][0].'"$1" "$file" | base64 -d
}

tcert=$(mktemp "$(dirname "$certout")/.extract.XXXXXX")
tkey=$(mktemp "$(dirname "$keyout")/.extract.XXXXXX")
trap 'rm -f "$tcert" "$tkey"' EXIT
entry certificate >"$tcert"
entry key >"$tkey"
grep -q 'BEGIN CERTIFICATE' "$tcert" || { echo "no certificate for $domain in $file" >&2; exit 1; }

if [ -f "$certout" ] && [ -f "$keyout" ] && cmp -s "$tcert" "$certout" && cmp -s "$tkey" "$keyout"; then
	exit 0
fi
chmod 0644 "$tcert"
chmod 0600 "$tkey"
# Key first: a reader never sees a new certificate with an old key for long.
mv -f "$tkey" "$keyout"
mv -f "$tcert" "$certout"
echo "certificate updated: $certout"
if [ -n "$hook" ]; then
	sh -c "$hook"
fi
