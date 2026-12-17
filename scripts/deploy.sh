#!/usr/bin/env bash
# Stand up a real AKS cluster and deploy the full secured stack:
#   Cilium dataplane -> Kyverno + the admission policies -> NetworkPolicies ->
#   least-privilege RBAC -> the hardened app -> Falco runtime detection.
#
# Costs money on your Azure subscription. Tear it down with scripts/destroy.sh.
# Requires: az, kubectl, helm, openssl.
set -euo pipefail

RG="${RG:-rg-k8s-sec-hardening}"
LOCATION="${LOCATION:-polandcentral}"
CLUSTER="${CLUSTER:-k8s-sec-hardening}"
NODE_SIZE="${NODE_SIZE:-Standard_B2as_v2}"
NODE_COUNT="${NODE_COUNT:-2}"
KYVERNO_CHART="${KYVERNO_CHART:-3.10.0}"   # chart for Kyverno app v1.20.0
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo ">> Creating resource group $RG in $LOCATION"
az group create -n "$RG" -l "$LOCATION" --tags project=k8s-security-hardening -o none

# No SSH key on the nodes at all: node access goes through the Kubernetes API only.
echo ">> Creating AKS cluster $CLUSTER (Cilium dataplane, free tier, no node SSH)"
az aks create -g "$RG" -n "$CLUSTER" -l "$LOCATION" \
  --node-count "$NODE_COUNT" --node-vm-size "$NODE_SIZE" \
  --network-plugin azure --network-plugin-mode overlay --network-dataplane cilium \
  --tier free --no-ssh-key --enable-oidc-issuer --enable-workload-identity \
  --tags project=k8s-security-hardening -o none

echo ">> Fetching credentials"
az aks get-credentials -g "$RG" -n "$CLUSTER" --overwrite-existing

echo ">> Installing Kyverno (chart $KYVERNO_CHART)"
helm repo add kyverno https://kyverno.github.io/kyverno >/dev/null
helm repo update >/dev/null
helm upgrade --install kyverno kyverno/kyverno \
  --namespace kyverno --create-namespace --version "$KYVERNO_CHART" --wait

echo ">> Installing Falco with the custom shop rules (JSON alerts)"
helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null
helm repo update >/dev/null
helm upgrade --install falco falcosecurity/falco \
  --namespace falco --create-namespace \
  --set tty=true --set falco.json_output=true \
  --set-file customRules."shop-rules\.yaml"="$HERE/runtime/falco-rules.yaml" --wait

echo ">> Applying the admission policies"
kubectl apply -f "$HERE/policies/pod-security/" \
              -f "$HERE/policies/supply-chain/" \
              -f "$HERE/policies/governance/" \
              -f "$HERE/policies/images/"

echo ">> Namespace, network segmentation and RBAC"
kubectl apply -f "$HERE/app/00-namespace.yaml"
kubectl apply -f "$HERE/network-policies/" -f "$HERE/rbac/"

echo ">> Database credentials (generated, never stored in git)"
kubectl create secret generic db-credentials -n shop \
  --from-literal=password="$(openssl rand -base64 24)" \
  --dry-run=client -o yaml | kubectl apply -f -

echo ">> Deploying the hardened app"
kubectl apply -f "$HERE/app/10-db.yaml" -f "$HERE/app/20-web.yaml"
kubectl -n shop rollout status deploy/db --timeout=300s
kubectl -n shop rollout status deploy/web --timeout=300s

echo
echo ">> Done. Measure it:"
echo "   node scripts/admission-matrix.mjs --stage live --latency 30"
echo "   kubectl apply -f tests/live/outsider-probe.yaml && node scripts/netcheck.mjs"
echo "   node scripts/falcocheck.mjs"
