#!/usr/bin/env bash
# Fuzz everything qtd parses from a guest's agent (invariant 3), FUZZTIME each (default 30s):
#   make fuzz                 FUZZTIME=5m make fuzz
# Crashers land in testdata/fuzz/<Target>/ next to the target; commit them as regression seeds.
set -euo pipefail
cd "$(dirname "$0")/.."
T=${FUZZTIME:-30s}
fail=0
for spec in agentproto:FuzzReadFrame agentproto:FuzzFrameRoundTrip agentproto:FuzzDataReader agentproto:FuzzDecode \
	backend/firecracker:FuzzReadResult backend/firecracker:FuzzReadManifest backend/firecracker:FuzzGuestEvent; do
	pkg=./internal/${spec%%:*}
	fn=${spec##*:}
	if out=$(go test -run '^$' -fuzz "^${fn}\$" -fuzztime "$T" "$pkg" 2>&1); then
		echo "$fn: ok, $(echo "$out" | grep -o 'execs: [0-9]*' | tail -1)"
	else
		echo "$fn: FAILED"
		echo "$out" | tail -20
		fail=1
	fi
done
exit $fail
