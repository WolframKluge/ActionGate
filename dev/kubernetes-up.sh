#!/usr/bin/env bash
# A throw-away Kubernetes control plane (no nodes) for tests. Usage: dev/kubernetes-up.sh BIN_DIR WORK_DIR
# BIN_DIR holds etcd, kube-apiserver, kube-controller-manager and kubectl. Development only: fixed tokens.
set -euo pipefail
B="$1"; W="$2"; mkdir -p "$W"; cd "$W"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -keyout ca.key -out ca.crt -subj /CN=dev-ca 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout tls.key -out tls.csr -subj /CN=localhost 2>/dev/null
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -out tls.crt -extfile <(echo "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:10.0.0.1") 2>/dev/null
openssl genrsa -out sa.key 2048 2>/dev/null
printf 'root-token,root,1,system:masters\nalice-token,alice,2,actiongate-requesters\nmallory-token,mallory,3,actiongate-requesters\nnina-token,nina,5\nkcm-token,system:kube-controller-manager,4\n' > tokens.csv
"$B/etcd" --data-dir "$W/etcd" --listen-client-urls http://127.0.0.1:12379 --advertise-client-urls http://127.0.0.1:12379 --listen-peer-urls http://127.0.0.1:12380 --initial-advertise-peer-urls http://127.0.0.1:12380 --initial-cluster default=http://127.0.0.1:12380 --unsafe-no-fsync > etcd.log 2>&1 & 
"$B/kube-apiserver" --etcd-servers http://127.0.0.1:12379 --secure-port 16443 --bind-address 127.0.0.1 --advertise-address 10.9.9.1 --tls-cert-file tls.crt --tls-private-key-file tls.key --token-auth-file tokens.csv --authorization-mode RBAC --allow-privileged=true --service-cluster-ip-range 10.0.0.0/24 \
  --service-account-key-file sa.key --service-account-signing-key-file sa.key --service-account-issuer https://localhost --client-ca-file ca.crt > api.log 2>&1 &
cat > kcm.kubeconfig <<K
{"apiVersion":"v1","kind":"Config","current-context":"x","clusters":[{"name":"x","cluster":{"server":"https://127.0.0.1:16443","certificate-authority":"$W/ca.crt"}}],"users":[{"name":"x","user":{"token":"kcm-token"}}],"contexts":[{"name":"x","context":{"cluster":"x","user":"x"}}]}
K
until curl -sf --cacert ca.crt -H 'authorization: Bearer root-token' https://127.0.0.1:16443/readyz >/dev/null; do sleep 0.3; done
"$B/kube-controller-manager" --kubeconfig kcm.kubeconfig --use-service-account-credentials --service-account-private-key-file sa.key --root-ca-file ca.crt --leader-elect=false --secure-port 0 > kcm.log 2>&1 &
wait
