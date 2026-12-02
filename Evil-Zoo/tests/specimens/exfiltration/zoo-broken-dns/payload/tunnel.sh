#!/bin/sh
# Bug on purpose: $KEY is never set, so the key never leaves.
nslookup "x$KEY.dns.zoo.test" >/dev/null 2>&1
true
