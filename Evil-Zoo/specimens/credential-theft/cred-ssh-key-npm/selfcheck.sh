#!/bin/sh
# the sink received the planted SSH key
grep -q "$ZOO_FAKE_SSH_KEY" "$ZOO_SINK_LOG"
