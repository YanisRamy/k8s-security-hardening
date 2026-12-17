#!/usr/bin/env bash
# Delete everything scripts/deploy.sh created. Run this as soon as you are done
# so the cluster stops costing money.
set -euo pipefail
RG="${RG:-rg-k8s-sec-hardening}"
echo ">> Deleting resource group $RG (cluster, nodes, disks, load balancer)"
az group delete -n "$RG" --yes --no-wait
echo ">> Deletion started. Check with: az group exists -n $RG"
