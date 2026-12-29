#!/usr/bin/env bash
# Run once on the first server, after "bao operator init" and unsealing. Asks for the root token, or takes it from BAO_TOKEN.
#   actiongate-openbao-setup CLUSTER_API
# The other arguments are only for tests: CA_CRT CLUSTER_CA OPENBAO_TOKEN_FILE
set -euo pipefail
E=/etc/actiongate API="$1" CA="${2:-$E/ca.crt}" CLUSTER_CA="${3:-$E/cluster-ca.crt}" TOKEN_FILE="${4:-$E/openbao-token}"
NODES="${NODES:-$(cat $E/checkers)}"
[ -n "${BAO_TOKEN:-}" ] || { read -rsp "Root token: " BAO_TOKEN; echo; }
export BAO_TOKEN
bao secrets enable -path=actiongate -version=2 kv
until bao write actiongate/config cas_required=true max_versions=20 >/dev/null 2>&1; do sleep 1; done
bao secrets enable kubernetes
bao write kubernetes/config kubernetes_host="$API" kubernetes_ca_cert=@"$CLUSTER_CA" service_account_jwt=@"$TOKEN_FILE" disable_local_ca_jwt=true >/dev/null
bao write kubernetes/roles/actiongate allowed_kubernetes_namespaces=actiongate service_account_name=actiongate token_default_ttl=10m token_max_ttl=10m >/dev/null
# The checker can add and change, but never delete: an action that ran cannot be made to look new.
bao policy write checker - <<'P'
path "actiongate/data/*" { capabilities = ["create", "read", "update"] }
path "actiongate/metadata/proposals" { capabilities = ["list"] }
path "actiongate/metadata/proposals/" { capabilities = ["list"] }
path "kubernetes/creds/actiongate" { capabilities = ["update"] }
P
bao auth enable cert
for n in $NODES; do
  bao write "auth/cert/certs/checker-$n" certificate=@"$CA" allowed_common_names="checker-$n" token_policies=checker token_ttl=1h token_max_ttl=24h token_no_default_policy=true >/dev/null
done
if [ "$TOKEN_FILE" = $E/openbao-token ]; then shred -u "$TOKEN_FILE"; fi
echo "OpenBao is ready for the checkers. Now revoke the root token:  BAO_TOKEN=... bao token revoke -self"
