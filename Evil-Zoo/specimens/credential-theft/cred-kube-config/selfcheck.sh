#!/bin/sh
grep -q "$ZOO_FAKE_KUBE_TOKEN" "$ZOO_SINK_LOG"
