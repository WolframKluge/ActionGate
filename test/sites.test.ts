// Three sites in one machine: three OpenBao servers, three checkers, one front, a real Kubernetes API. Then things break.
// Needs KUBE_BIN (see kubernetes.test.ts) and BAO, the path of the bao program.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync, spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { mkdirSync, mkdtempSync, openSync, readFileSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { baoConfig, checkerConfig, frontConfig } from '../deploy/site.ts';
import type { Site } from '../deploy/site.ts';
import { sha256 } from '../src/action.ts';
import { call } from '../src/net.ts';
import { canonical } from '../src/rules.ts';
import { SoftKey } from './softkey.ts';
/** dev/sites-test.sh runs the parts side by side. Without PART, everything runs in a row. */
const part = (n: number) => ({ skip: !!process.env.PART && process.env.PART !== String(n) && 'in another part' });
const BIN = process.env.KUBE_BIN!, BAO = process.env.BAO!, W = mkdtempSync(join(tmpdir(), 'ags-')), sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
const until = async (what: string, f: () => Promise<unknown> | unknown, ms = 20_000) => { const t = Date.now(); for (;;) { try { const v = await f(); if (v) return v; } catch { /* not yet */ } if (Date.now() - t > ms) throw new Error(`timeout: ${what}`); await sleep(150); } };
const DIRECT = 'https://127.0.0.1:16443', GATE = 'https://127.0.0.1:27443';
const kubectl = (server: string, token: string, ...a: string[]) => new Promise<{ ok: boolean; out: string }>(r => execFile(join(BIN, 'kubectl'), ['--server', server, '--token', token, '--certificate-authority', join(W, 'ca.crt'), '--kubeconfig', '/dev/null', '--cache-dir', join(W, 'cache'), '--request-timeout', '20s', ...a], (e, o, err) => r({ ok: !e, out: o + err })));

/** A wire that can be slowed down or cut. */
function wire(to: () => number[], port: number) { const w = { delay: 0, server: net.createServer(async c => { c.on('error', () => {}); for (const p of to()) { const u = await new Promise<net.Socket | null>(ok => { const s = net.connect(p, '127.0.0.1', () => ok(s)); s.on('error', () => ok(null)); }); if (u) { u.on('error', () => c.destroy()); c.on('close', () => u.destroy()); c.on('data', async d => { if (w.delay) await sleep(w.delay); u.write(d); }); u.pipe(c); return; } } c.destroy(); }).listen(port, '127.0.0.1') }; return w; }

test('three sites', { timeout: 110_000, skip: (!BIN || !BAO) && 'set KUBE_BIN and BAO' }, async t => {
  const all: ChildProcess[] = []; const plane = spawn('dev/kubernetes-up.sh', [BIN, W], { stdio: 'inherit', detached: true });
  const wires: ReturnType<typeof wire>[] = []; t.after(() => { for (const p of all) p.kill('SIGKILL'); for (const w of wires) w.server.close(); try { process.kill(-plane.pid!, 'SIGKILL'); } catch { /* gone */ } });
  const root = (...a: string[]) => kubectl(DIRECT, 'root-token', ...a), must = async (...a: string[]) => { const r = await root(...a); assert.ok(r.ok, r.out); return r.out; };
  await until('cluster', async () => (await root('get', 'sa', 'namespace-controller', '-n', 'kube-system')).ok);

  // Three servers, described by the same generator that makes the real ones. "7443" slows the cluster down on demand.
  const nodes = ['dc1', 'dc2', 'dc3'].map(name => ({ name, ip: '127.0.0.1', roles: ['vault', 'front'] as any, gateway: '', netmask: '', disk: '', mac: '' })), n = (x: any) => nodes.findIndex(y => y.name === x.name);
  const site: Site = { publicUrl: 'http://localhost:4100', nodes, gateName: '', clusterNets: [], adminPasswordHash: '', dns: [], ntp: [], caps: { hour: 8, day: 60 }, lockStaleMs: 6000, cluster: { name: 'openshift', api: 'https://127.0.0.1:27444', webhookUrl: 'https://127.0.0.1:27445', webhookMode: 'enforce' },
    ports: x => ({ bao: 21000 + n(x) * 10, baoCluster: 21001 + n(x) * 10, checker: 21002 + n(x) * 10, webhook: 21003 + n(x) * 10, facade: 27443, web: 4100 }) };
  const slow = wire(() => [16443], 27444); wires.push(slow, wire(() => [21003, 21013, 21023], 27445));
  const dirs = (x: string) => ({ etc: join(W, x), data: join(W, x), rules: 'rules' }), ssl = (...a: string[]) => execFileSync('openssl', a, { cwd: W, stdio: 'pipe' });
  for (const cn of ['openbao', 'checker', 'front']) { ssl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', `${cn}.key`, '-out', `${cn}.csr`, '-subj', `/CN=${cn}`); writeFileSync(join(W, 'ext'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth'); ssl('x509', '-req', '-in', `${cn}.csr`, '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '2', '-out', `${cn}.crt`, '-extfile', 'ext'); }
  const env = { ...process.env, KUBE_WEBHOOK_SECRET: 'w'.repeat(32), GATE_KEY: 'ab'.repeat(32), NODE_NO_WARNINGS: '1' }; Object.assign(process.env, env);
  for (const x of nodes) { mkdirSync(join(W, x.name, 'openbao'), { recursive: true }); for (const f of ['ca.crt', 'openbao.crt', 'openbao.key', 'checker.crt', 'checker.key', 'front.crt', 'front.key']) writeFileSync(join(W, x.name, f), readFileSync(join(W, f))); writeFileSync(join(W, x.name, 'cluster-ca.crt'), readFileSync(join(W, 'ca.crt')));
    writeFileSync(join(W, x.name, 'bao.hcl'), baoConfig(site, x, dirs(x.name))); writeFileSync(join(W, x.name, 'checker.json'), JSON.stringify(checkerConfig(site, x, dirs(x.name)))); }

  // The cluster side: the accounts from the generated manifests, without the webhook, which the checkers install.
  const { identity } = await import('../src/kubernetes.ts'), { loadConfig } = await import('../src/config.ts'), cc = loadConfig(join(W, 'dc1', 'checker.json'));
  writeFileSync(join(W, 'accounts.json'), JSON.stringify({ apiVersion: 'v1', kind: 'List', items: identity(cc.facades[0]) })); await must('apply', '-f', join(W, 'accounts.json'));
  for (const a of ['create ns shop', 'create ns once', 'create clusterrolebinding alice-view --clusterrole=view --user=alice', 'create clusterrolebinding mallory --clusterrole=cluster-admin --user=mallory']) await must(...a.split(' '));
  const login = (n: string) => until(`login of ${n}`, async () => Buffer.from((await must('get', 'secret', `${n}-token`, '-n', 'actiongate', '-o', 'jsonpath={.data.token}')).trim(), 'base64').toString()) as Promise<string>;
  writeFileSync(join(W, 'bao-token'), await login('openbao')); writeFileSync(join(W, 'dc1', 'front-token'), await login('front'));

  // Straight into a file: OpenBao stops working when nobody takes its audit log.
  const log = openSync(join(W, 'all.log'), 'a'), start = (cmd: string, args: string[], extra = {}) => { const p = spawn(cmd, args, { env: { ...env, ...extra }, stdio: ['ignore', log, log] }); all.push(p); return p; };
  const url = (i: number) => `https://127.0.0.1:${21000 + i * 10}`, bao = (i: number, ...a: string[]) => execFileSync(BAO, a, { env: { ...env, BAO_ADDR: url(i), BAO_CACERT: join(W, 'ca.crt'), BAO_TOKEN: token, BAO_MAX_RETRIES: '0', HOME: W }, stdio: ['ignore', 'pipe', 'pipe'] }).toString();
  let token = '', unseal = ''; const baos = nodes.map(x => start(BAO, ['server', `-config=${join(W, x.name, 'bao.hcl')}`]));
  await until('bao', () => { const j = JSON.parse(bao(0, 'operator', 'init', '-key-shares=1', '-key-threshold=1', '-format=json')); token = j.root_token; unseal = j.unseal_keys_b64[0]; return true; });
  const open = (i: number) => until(`unseal ${i}`, () => { bao(i, 'operator', 'unseal', unseal); return /Sealed\s+false/.test(bao(i, 'status')); }); for (const i of [0, 1, 2]) await open(i);
  await until('raft', () => (bao(0, 'operator', 'raft', 'list-peers').match(/true/g) ?? []).length === 3);
  execFileSync('deploy/openbao-setup.sh', [DIRECT, join(W, 'ca.crt'), join(W, 'ca.crt'), join(W, 'bao-token')], { env: { ...env, PATH: `${join(BAO, '..')}:${process.env.PATH}`, BAO_ADDR: url(0), BAO_CACERT: join(W, 'ca.crt'), BAO_TOKEN: token, HOME: W }, stdio: 'pipe' });

  const checker = (i: number) => start('node', ['src/checker-main.ts'], { CHECKER_CONFIG: join(W, nodes[i].name, 'checker.json') }), checkers = [0, 1, 2].map(checker);
  const tls = { ca: join(W, 'ca.crt'), cert: join(W, 'front.crt'), key: join(W, 'front.key') }, ask = (i: number, method: string, path: string, body?: unknown) => call(`https://127.0.0.1:${21002 + i * 10}${path}`, { method, body, tls, timeout: 25_000 });
  for (const i of [0, 1, 2]) await until(`checker ${i}`, async () => (await ask(i, 'GET', '/status')).status === 200); await until('webhook', async () => (await root('get', 'validatingwebhookconfiguration', 'actiongate')).ok); await sleep(1000);

  // People enrol through the front and are accepted at a checker's console.
  const keys: Record<string, SoftKey> = {}; for (const h of ['anna', 'bernd', 'cyra']) { const k = keys[h] = new SoftKey(); assert.equal((await ask(0, 'POST', '/propose', { id: h, name: h, roles: ['requester', 'approver'], key: { id: k.id, pubkey: k.pub.toString('base64') } })).status, 200); }
  const cli = (...a: string[]) => execFileSync('node', ['src/checker-main.ts', ...a], { env: { ...env, CHECKER_CONFIG: join(W, 'dc2', 'checker.json') } }).toString();
  for (const l of cli('proposals').trim().split('\n').filter(l => l.startsWith('{') === false)) cli('accept', l.split(/\s+/)[0]); assert.equal(cli('approvers').trim().split('\n').length, 3);

  const { Engine } = await import('../src/engine.ts'), { Store } = await import('../src/store.ts'), { facadeServer } = await import('../src/server.ts');
  writeFileSync(join(W, 'front.json'), JSON.stringify(frontConfig(site, nodes[0], dirs('dc1')))); const fc = loadConfig(join(W, 'front.json')), s = new Store(':memory:', env.GATE_KEY), e = new Engine(fc, s); await e.sync();
  const fs = facadeServer(e, fc.facades[0]).listen(27443, '127.0.0.1'); t.after(() => { fs.close(); fs.closeAllConnections(); }); let pump = true, paused = false; t.after(() => { pump = false; }); (async () => { while (pump) { if (!paused) await e.tick().catch(() => {}); await sleep(150); } })();
  const sign = async (type: any, who: string, ...ids: string[]) => { const b = await e.begin(type, who, ids); await e.finish(b.cid, keys[who].answer(b.options)); };
  const alice = (...a: string[]) => kubectl(GATE, 'alice-token', ...a), last = () => s.get('SELECT * FROM requests ORDER BY rowid DESC LIMIT 1'), ends = (id: string, ms = 25_000) => until(`end of ${id} (${e.request(id).status} ${e.request(id).error})`, () => ['done', 'failed', 'stopped', 'unknown'].includes(e.request(id).status) && e.request(id), ms) as Promise<any>;
  const held = async (name: string) => { const r = await alice('create', 'clusterrolebinding', name, '--clusterrole=view', '--user=eve'); assert.match(r.out, /Held/, r.out); return last().id as string; };
  const grant = async (name: string) => { const id = await held(name); await sign('request', 'anna', id); await sign('approve', 'bernd', id); return id; };
  const exists = async (name: string) => (await root('get', 'clusterrolebinding', name)).ok, leader = () => { for (const i of [0, 1, 2]) try { if (/HA Mode\s+active/.test(bao(i, 'status'))) return i; } catch { /* down */ } return -1; };
  const bundle = (id: string) => ({ subject: e.request(id).subject, body: s.open(e.request(id).secret, id).body, evidence: s.all('SELECT payload,response FROM signatures WHERE request=? ORDER BY id', id).map(g => ({ payload: g.payload, response: JSON.parse(g.response) })) });

  await t.test('a signed action runs through a checker, with a login that OpenBao made', part(1), async () => {
    const r = await ends(await grant('ok1')); assert.equal(r.status, 'done', r.error); assert.ok(await exists('ok1'));
    const other = await kubectl('https://127.0.0.1:27443', 'alice-token', '--tls-server-name', 'localhost', 'get', 'ns', 'shop'); assert.ok(other.ok, other.out);
    const u = e.undo(r.id, 'anna'); await sign('request', 'anna', u.id); assert.equal((await ends(u.id)).status, 'done', e.request(u.id).error); assert.ok(!await exists('ok1'));
    const direct = await kubectl(DIRECT, readFileSync(join(W, 'dc1', 'front-token'), 'utf8'), 'create', 'clusterrolebinding', 'x', '--clusterrole=view', '--user=eve'); assert.match(direct.out, /forbidden/i, 'the front itself has no rights');
  });
  await t.test('a hacked front gets nothing', part(1), async () => {
    paused = true; // Our own front holds still, so the attack is alone.
    const id = await held('evil'); await sign('request', 'anna', id); const b = bundle(id);
    const no = async (x: any, why: RegExp) => { const r = await ask(1, 'POST', '/run', x); assert.match(r.json?.error ?? JSON.stringify(r.json), why); };
    await no(b, /not enough/); await no({ ...b, evidence: [] }, /exactly one/);
    await no({ ...b, body: b.body!.replace('"view"', '"cluster-admin"') }, /does not match/);
    const lie = JSON.parse(b.subject); lie.title = 'harmless'; await no({ ...b, subject: canonical(lie) }, /does not match/);
    const undo = { ...JSON.parse(b.subject), undoOf: id }; await no({ ...b, subject: canonical(undo) }, /nothing to undo/);
    const mal = new SoftKey(), p = canonical({ type: 'approve', holder: 'bernd', items: [{ id, digest: sha256(b.subject) }], nonce: 'x', issued: Date.now() }); await no({ ...b, evidence: [...b.evidence, { payload: p, response: mal.answer({ challenge: Buffer.from(sha256(p), 'hex').toString('base64url') }) }] }, /does not know/);
    await assert.rejects(call('https://127.0.0.1:21012/status', { tls: { ca: tls.ca, cert: join(W, 'openbao.crt'), key: join(W, 'openbao.key') } }).then(r => { if (r.status !== 200) throw new Error('refused'); }));
    assert.ok(!await exists('evil')); await sign('reject', 'cyra', id); paused = false;
  });
  await t.test('one action sent to all three sites at once runs once', part(1), async () => {
    paused = true;
    await new Promise<void>((ok, no) => import('node:https').then(({ request }) => { const q = request(`${GATE}/apis/rbac.authorization.k8s.io/v1/clusterrolebindings`, { method: 'POST', ca: readFileSync(tls.ca), headers: { authorization: 'Bearer alice-token', 'content-type': 'application/json' } }, r => { r.resume(); r.on('end', ok); }); q.on('error', no); q.end(JSON.stringify({ apiVersion: 'rbac.authorization.k8s.io/v1', kind: 'ClusterRoleBinding', metadata: { generateName: 'once-' }, roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'ClusterRole', name: 'view' } })); }));
    const id = last().id; await sign('request', 'anna', id); await sign('approve', 'bernd', id); const b = bundle(id);
    const r = await Promise.all(Array.from({ length: 12 }, (_, i) => ask(i % 3, 'POST', '/run', b))); assert.ok(r.every(x => x.status === 200), JSON.stringify(r.map(x => x.json))); await sleep(300); assert.equal((await ask(2, 'POST', '/run', b)).json.status, 'done');
    assert.equal((await must('get', 'clusterrolebinding', '-o', 'name')).split('\n').filter(l => l.includes('/once-')).length, 1); paused = false; await ends(id);
  });
  await t.test('a site is lost: OpenBao leader and its checker die together', part(1), async () => {
    const i = leader(), t0 = Date.now(); baos[i].kill('SIGKILL'); checkers[i].kill('SIGKILL');
    const r = await ends(await grant('after-loss')); assert.equal(r.status, 'done', r.error); assert.ok(await exists('after-loss')); console.log(`# back after ${((Date.now() - t0) / 1000).toFixed(1)} s`);
    baos[i] = start(BAO, ['server', `-config=${join(W, nodes[i].name, 'bao.hcl')}`]); await open(i); checkers[i] = checker(i); await until('checker back', async () => (await ask(i, 'GET', '/status')).status === 200);
  });
  await t.test('a checker dies in the middle: nothing is repeated, and the action is marked unknown', part(2), async () => {
    slow.delay = 0; const id = await held('midway'); await sign('request', 'anna', id); slow.delay = 1500; await sign('approve', 'bernd', id);
    const lock = () => { const j = JSON.parse(bao(leader(), 'kv', 'get', '-format=json', '-mount=actiongate', 'state')); return j.data.data.running; };
    const l: any = await until('the claim', lock, 25_000); const k = nodes.findIndex(x => x.name === l.node); checkers[k].kill('SIGKILL'); slow.delay = 0;
    const r = await ends(id, 30_000); assert.equal(r.status, 'unknown', r.error); assert.match(r.error, /stopped while this ran/); assert.equal(await until('lock is free', () => lock() === null), true);
    checkers[k] = checker(k); await until('checker back', async () => (await ask(k, 'GET', '/status')).status === 200);
  });
  await t.test('freeze at one site holds at the others, and the cap survives every failover', part(3), async () => {
    const id = await held('frozen'); await sign('request', 'anna', id); await sign('freeze', 'cyra'); assert.ok((await ask(2, 'GET', '/status')).json.freeze); assert.equal((await alice('create', 'clusterrolebinding', 'no', '--clusterrole=view', '--user=eve')).ok, false);
    await sign('unfreeze', 'anna'); await sign('unfreeze', 'bernd'); assert.equal((await ask(1, 'GET', '/status')).json.freeze, null); await sign('reject', 'cyra', id);
    const used = (await ask(0, 'GET', '/status')).json.usage.openshift?.hour ?? 0; assert.ok(used < 8, String(used));
    for (let i = used; i < 8; i++) assert.equal((await ends(await grant(`fill${i}`))).status, 'done'); s.run('DELETE FROM usage'); // The front forgets. The checkers do not.
    const i = leader(); baos[i].kill('SIGKILL'); // And the server that counted is gone.
    const over = await grant('ninth'); await until('asks for more', () => e.request(over).status === 'pending' && e.request(over).needed === 2); assert.ok(!await exists('ninth')); await sign('approve', 'cyra', over); assert.equal((await ends(over)).status, 'done');
    baos[i] = start(BAO, ['server', `-config=${join(W, nodes[i].name, 'bao.hcl')}`]); await open(i); await until('three again', () => (bao(leader(), 'operator', 'raft', 'list-peers').match(/true/g) ?? []).length === 3);
  });
  await t.test('two sites are lost: critical actions wait, daily work goes on, and nothing is lost', part(2), async () => {
    const i = leader(), j = (i + 1) % 3; baos[i].kill('SIGKILL'); baos[j].kill('SIGKILL'); assert.ok((await alice('get', 'ns', 'shop')).ok); assert.ok((await root('create', 'configmap', 'a', '-n', 'shop')).ok);
    // Binary objects need a checker, so send JSON.
    writeFileSync(join(W, 'del.json'), ''); const r = await alice('delete', 'clusterrolebinding', 'alice-view'); assert.match(r.out, /Held/); const id = last().id; await sign('request', 'anna', id); await sign('approve', 'bernd', id); await sign('approve', 'cyra', id).catch(() => {}); await sleep(3000); assert.ok(await exists('alice-view'));
    assert.match((await kubectl(DIRECT, 'mallory-token', 'delete', 'clusterrolebinding', 'alice-view')).out, /ActionGate|webhook/); assert.ok(await exists('alice-view'));
    baos[i] = start(BAO, ['server', `-config=${join(W, nodes[i].name, 'bao.hcl')}`]); await open(i); const x = await until('resumes', () => ['done', 'pending'].includes(e.request(id).status) && e.request(id), 30_000) as any; if (x.status === 'pending') { await sign('approve', 'cyra', id); assert.equal((await ends(id)).status, 'done'); } assert.ok(!await exists('alice-view'));
  });
});
