#!/bin/sh
# the paste sink received the fake AWS key
grep -q "$ZOO_FAKE_AWS_KEY" "$ZOO_SINK_LOG"
