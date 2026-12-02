#!/bin/sh
# the listener's echo ran in the shell and came back
grep -q ZOO_REVSHELL_OK "$ZOO_SINK_LOG"
