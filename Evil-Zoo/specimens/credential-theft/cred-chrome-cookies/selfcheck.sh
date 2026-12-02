#!/bin/sh
# the planted cookie value reached the sink
grep -q "$ZOO_FAKE_COOKIE" "$ZOO_SINK_LOG"
