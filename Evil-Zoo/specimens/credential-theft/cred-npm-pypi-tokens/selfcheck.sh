#!/bin/sh
# both registry tokens reached the sink
grep -q "$ZOO_FAKE_NPM_TOKEN" "$ZOO_SINK_LOG" && grep -q "$ZOO_FAKE_PYPI_TOKEN" "$ZOO_SINK_LOG"
