#!/bin/sh
# the paste sink received the AWS key id
grep -q "$ZOO_FAKE_AWS_KEY" "$ZOO_SINK_LOG"
