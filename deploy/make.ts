// Makes everything that the servers need from one site file. Run it on an administration computer that is kept offline.
//   node deploy/make.ts site.json cluster > cluster.json    first: the accounts to create in the cluster
//   node deploy/make.ts site.json OUT_DIR RPM_DIR           then: the servers
// OUT_DIR/ca.key can make new certificates: move it to a safe place. OUT_DIR/<server>/ holds the secrets of that server.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { join, resolve } from 'node:path';
import { baoConfig, checkerConfig, frontConfig } from './site.ts';
import type { Node, Site } from './site.ts';
import { identity } from '../src/kubernetes.ts';

const [file, outDir, rpmDir] = process.argv.slice(2); if (!rpmDir && outDir !== 'cluster') { console.error('usage: node deploy/make.ts site.json cluster | node deploy/make.ts site.json OUT_DIR RPM_DIR'); process.exit(2); }
const site = JSON.parse(readFileSync(file, 'utf8')) as Site, here = import.meta.dirname, out = resolve(outDir), host = (u: string) => new URL(u).hostname;
const stop = (m: string): never => { console.error(`site file: ${m}`); process.exit(1); };
const vaults = site.nodes.filter(n => n.roles.includes('vault')), fronts = site.nodes.filter(n => n.roles.includes('front'));
if (outDir === 'cluster') {
  const f = { ...checkerConfig(site, site.nodes[0]).facades[0], ...JSON.parse(readFileSync(join(here, '../rules/openshift.json'), 'utf8')) };
  console.log(JSON.stringify({ apiVersion: 'v1', kind: 'List', items: identity(f) }, null, 2)); process.exit(0);
}
if (vaults.length !== 3 && vaults.length !== 5) stop('3 or 5 servers need the role "vault". With 2 or 4, losing one site can stop everything.');
if (!fronts.length) stop('no server has the role "front"');
if (!site.publicUrl.startsWith('https://')) stop('publicUrl must be https');
if (!site.adminPasswordHash?.startsWith('$6$')) stop('make adminPasswordHash with: openssl passwd -6');
if (new Set(site.nodes.map(n => n.ip)).size !== site.nodes.length) stop('two servers have the same address');
for (const n of site.nodes) {
  if (!/^[a-z0-9.-]+$/.test(n.name) || [n.ip, n.gateway, n.netmask].some(a => !isIP(a)) || !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(n.mac)) stop(`${n.name}: name, ip, gateway, netmask or mac is wrong`);
  if (!/^\/dev\/disk\/by-(id|path)\/[\w:.+-]+$/.test(n.disk)) stop(`${n.name}: name the disk as /dev/disk/by-id/..., because it is erased`);
}
const c = site.cluster, given = (k: 'caFile' | 'frontTokenFile' | 'openbaoTokenFile') => { const f = c[k] && resolve(file, '..', c[k]); if (!f || !existsSync(f)) stop(`cluster.${k} is missing. Create the accounts in the cluster first, see the README.`); return readFileSync(f as string, 'utf8').trim(); };
const clusterCa = given('caFile'), frontToken = given('frontTokenFile'), baoToken = given('openbaoTokenFile');
if (existsSync(out)) stop(`${out} exists already. New keys would lock out the running servers.`);
const rpms = readdirSync(rpmDir).filter(f => f.endsWith('.rpm')); for (const p of ['openbao', 'actiongate']) if (rpms.filter(f => f.startsWith(p)).length !== 1) stop(`${rpmDir} must hold exactly one ${p} package`);

process.umask(0o077); mkdirSync(out, { recursive: true });
const ssl = (...a: string[]) => execFileSync('openssl', a, { cwd: out, stdio: 'pipe' }), put = (p: string, text: string) => writeFileSync(join(out, p), text);
ssl('req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-days', '3650', '-keyout', 'ca.key', '-out', 'ca.crt', '-subj', '/CN=ActionGate CA', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
/** The common name says what the program is, and OpenBao and the checkers go by it. */
function certificate(n: Node, kind: 'openbao' | 'checker' | 'front') {
  // Every checker has its own name, so that one can be cut off without the others.
  const at = `${n.name}/payload/${kind}`, cn = kind === 'checker' ? `checker-${n.name}` : kind, names = [n.name, ...(kind === 'front' ? [host(site.publicUrl), site.gateName] : kind === 'checker' ? [host(site.cluster.webhookUrl)] : [])];
  put('ext', `subjectAltName=${names.map(x => `DNS:${x}`).join(',')},IP:${n.ip}\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n`);
  ssl('req', '-newkey', 'rsa:3072', '-nodes', '-keyout', `${at}.key`, '-out', 'csr', '-subj', `/CN=${cn}`); ssl('x509', '-req', '-in', 'csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '825', '-out', `${at}.crt`, '-extfile', 'ext');
}
const webhookSecret = randomBytes(32).toString('hex');
for (const n of site.nodes) {
  const p = `${n.name}/payload`; mkdirSync(join(out, p), { recursive: true });
  for (const r of rpms) { copyFileSync(join(rpmDir, r), join(out, p, r)); chmodSync(join(out, p, r), 0o600); }
  copyFileSync(join(out, 'ca.crt'), join(out, p, 'ca.crt')); copyFileSync(join(here, 'install.sh'), join(out, p, 'install.sh'));
  put(`${p}/cluster-ca.crt`, clusterCa + '\n'); if (n === vaults[0]) put(`${p}/openbao-token`, baoToken);
  put(`${p}/roles`, n.roles.join('\n') + '\n');
  // Who may open which port. Everything else is closed.
  const rule = (from: string, port: number) => `rule family="ipv4" source address="${from}" port port="${port}" protocol="tcp" accept\n`; let fw = '';
  if (n.roles.includes('vault')) {
    certificate(n, 'openbao'); certificate(n, 'checker'); put(`${p}/checkers`, vaults.map(v => v.name).join(' ') + '\n'); put(`${p}/openbao.hcl`, baoConfig(site, n)); put(`${p}/checker.json`, JSON.stringify(checkerConfig(site, n), null, 2)); put(`${p}/checker.env`, `KUBE_WEBHOOK_SECRET=${webhookSecret}\n`);
    for (const v of vaults) if (v !== n) fw += rule(v.ip, 8200) + rule(v.ip, 8201);
    for (const f of fronts) if (f !== n) fw += rule(f.ip, 8300); for (const c of site.clusterNets) fw += rule(c, 8301);
  }
  if (n.roles.includes('front')) { certificate(n, 'front'); put(`${p}/front.json`, JSON.stringify(frontConfig(site, n), null, 2)); put(`${p}/front-token`, frontToken); put(`${p}/front.env`, `GATE_KEY=${randomBytes(32).toString('hex')}\n`); fw += rule('0.0.0.0/0', 8443) + rule('0.0.0.0/0', 6443); }
  put(`${p}/firewall`, fw);
  const v: Record<string, string> = { NAME: n.name, IP: n.ip, NETMASK: n.netmask, GATEWAY: n.gateway, MAC: n.mac, DNS: site.dns.join(','), DISK: n.disk, PASSWORD: site.adminPasswordHash, NTP: site.ntp.map(t => `timesource --ntp-server=${t}`).join('\n') };
  put(`${n.name}/ks.cfg`, readFileSync(join(here, 'kickstart.cfg'), 'utf8').replace(/@(\w+)@/g, (_, k) => v[k] ?? stop(`kickstart: ${k}`)));
}
execFileSync('rm', ['-f', 'ext', 'csr', 'ca.srl'], { cwd: out });
console.log(`Made ${site.nodes.map(n => n.name).join(', ')} in ${out}. Now make one USB stick for each:\n${site.nodes.map(n => `  mkksiso --ks ${n.name}/ks.cfg --add ${n.name}/payload LINUX_DVD.iso ${n.name}.iso`).join('\n')}`);
