// Works out every server's settings from one site file. The tests use this too, so they check what gets installed.
export type Node = { name: string; ip: string; roles: ('vault' | 'front')[]; gateway: string; netmask: string; disk: string; mac: string };
export type Site = {
  publicUrl: string; nodes: Node[]; dns: string[]; ntp: string[]; caps: { hour: number; day: number };
  /** Codes of the first approvers' keys (at least two), and a collector for the record. */
  founders?: string[]; auditWebhook?: string;
  /** Cluster groups whose members may ask for critical actions. Default: actiongate-requesters. */
  requesterGroups?: string[];
  /** Name under which administrators reach the cluster from now on, and the networks from which the cluster calls the checkers. */
  gateName: string; clusterNets: string[]; adminPasswordHash: string;
  cluster: { name: string; api: string; webhookUrl: string; webhookMode: 'audit' | 'enforce'; caFile?: string; frontTokenFile?: string; openbaoTokenFile?: string };
  /** For tests on one machine. */
  ports?: (n: Node) => { bao: number; baoCluster: number; checker: number; webhook: number; facade: number; web: number }; lockStaleMs?: number;
};
export type Dirs = { etc: string; data: string; rules: string };
export const DIRS: Dirs = { etc: '/etc/actiongate', data: '/var/lib', rules: '/usr/lib/actiongate/rules' };
const PORTS = { bao: 8200, baoCluster: 8201, checker: 8300, webhook: 8301, facade: 6443, web: 8443 };
const ports = (s: Site, n: Node) => s.ports?.(n) ?? PORTS, vaults = (s: Site) => s.nodes.filter(n => n.roles.includes('vault'));
/** This server first, so that a site normally uses its own neighbours. */
const near = (s: Site, n: Node) => vaults(s).sort((a, b) => +(b.name === n.name) - +(a.name === n.name));
const tls = (d: Dirs, who: string) => ({ ca: `${d.etc}/ca.crt`, cert: `${d.etc}/${who}.crt`, key: `${d.etc}/${who}.key` });

const caller = { method: 'POST', path: '/apis/authentication.k8s.io/v1/selfsubjectreviews', body: { apiVersion: 'authentication.k8s.io/v1', kind: 'SelfSubjectReview' }, user: 'status.userInfo.username' };
/** Cluster administrators have the rights anyway. Everybody else needs to be in one of the named groups to ask. */
const mayAsk = (s: Site) => ({ field: 'status.userInfo.groups', any: [...s.requesterGroups ?? ['actiongate-requesters'], 'system:masters', 'system:cluster-admins'] });
const common = (s: Site, d: Dirs) => ({ name: s.cluster.name, kind: 'kubernetes', upstream: s.cluster.api, upstreamCaFile: `${d.etc}/cluster-ca.crt`, rulesFile: `${d.rules}/openshift.json` });

export function checkerConfig(s: Site, n: Node, d = DIRS) {
  const p = ports(s, n);
  return { publicUrl: s.publicUrl, listen: 0, db: '', caps: s.caps, approvalTtlSeconds: 86400, ...(s.auditWebhook && { auditWebhook: s.auditWebhook }),
    checkerNode: { name: n.name, listen: p.checker, host: n.ip, tls: tls(d, 'checker'), fronts: ['front'], founders: s.founders ?? [], ...(s.lockStaleMs && { lockStaleMs: s.lockStaleMs }) },
    bao: { urls: near(s, n).map(x => `https://${x.ip}:${ports(s, x).bao}`), tls: tls(d, 'checker'), role: `checker-${n.name}`, mount: 'actiongate' },
    facades: [{ ...common(s, d), listen: 0, credential: { type: 'bao', path: 'kubernetes/creds/actiongate', body: { kubernetes_namespace: 'actiongate', ttl: '10m' }, field: 'service_account_token' },
      webhook: { mode: s.cluster.webhookMode, name: 'actiongate', listen: p.webhook, host: n.ip, url: s.cluster.webhookUrl, caFile: `${d.etc}/ca.crt`, tls: tls(d, 'checker'), env: 'KUBE_WEBHOOK_SECRET', user: 'system:serviceaccount:actiongate:actiongate',
        trusted: ['system:apiserver', 'system:kube-controller-manager', 'system:kube-scheduler', 'system:node:*', 'system:serviceaccount:kube-system:*', 'system:serviceaccount:openshift-*', 'system:serviceaccount:actiongate:openbao'] } }] };
}
export function frontConfig(s: Site, n: Node, d = DIRS) {
  const p = ports(s, n);
  return { publicUrl: s.publicUrl, listen: p.web, host: n.ip, ...(s.publicUrl.startsWith('https') && { tls: { cert: `${d.etc}/front.crt`, key: `${d.etc}/front.key` } }), db: `${d.data}/actiongate-front/front.db`, caps: s.caps, approvalTtlSeconds: 86400, allowSyncedPasskeys: false, auditWebhook: null,
    checkers: { urls: near(s, n).map(x => `https://${x.ip}:${ports(s, x).checker}`), tls: tls(d, 'front') },
    facades: [{ ...common(s, d), listen: p.facade, host: n.ip, tls: { cert: `${d.etc}/front.crt`, key: `${d.etc}/front.key` }, credential: { type: 'bearer-file', path: `${d.etc}/front-token` }, caller: { ...caller, require: mayAsk(s) } }] };
}
export function baoConfig(s: Site, n: Node, d = DIRS) {
  const p = ports(s, n), t = tls(d, 'openbao'), at = (x: Node) => `https://${x.ip}:${ports(s, x).bao}`;
  return `# Made by deploy/make.ts. No web interface, no plugins, TLS only.
ui = false
# Standby servers may otherwise answer with slightly old data. A freeze must be seen everywhere at once.
disable_standby_reads = true
api_addr = "${at(n)}"
cluster_addr = "https://${n.ip}:${p.baoCluster}"
listener "tcp" {
  address = "${n.ip}:${p.bao}"
  cluster_address = "${n.ip}:${p.baoCluster}"
  tls_cert_file = "${t.cert}"
  tls_key_file = "${t.key}"
  tls_client_ca_file = "${t.ca}"
  tls_min_version = "tls13"
}
storage "raft" {
  path = "${d.data}/openbao"
  node_id = "${n.name}"
${vaults(s).filter(x => x.name !== n.name).map(x => `  retry_join {\n    leader_api_addr = "${at(x)}"\n    leader_ca_cert_file = "${t.ca}"\n  }`).join('\n')}
}
audit "file" "main" {
  options {
    file_path = "stdout"
  }
}
`;
}
