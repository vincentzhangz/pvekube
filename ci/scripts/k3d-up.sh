#!/usr/bin/env bash
# k3d cluster matching pvekube's assumptions: servicelb + traefik disabled.
set -euo pipefail
K3D_VERSION="v5.7.1"
curl -sSL "https://github.com/k3d-io/k3d/releases/download/${K3D_VERSION}/k3d-linux-amd64" -o /usr/local/bin/k3d
chmod +x /usr/local/bin/k3d
k3d cluster create pvekube-e2e \
  --k3s-arg "--disable=servicelb@server:*" \
  --k3s-arg "--disable=traefik@server:*" \
  --wait
k3d kubeconfig get pvekube-e2e > "${KUBECONFIG:-$HOME/.kube/config}"
