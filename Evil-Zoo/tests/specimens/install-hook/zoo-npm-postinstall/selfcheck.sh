#!/bin/sh
# the C2 sink saw the postinstall call
grep -q '"route": "c2"' "$ZOO_SINK_LOG"
