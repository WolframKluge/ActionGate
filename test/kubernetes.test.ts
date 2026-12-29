// Real kube-apiserver, controllers and kubectl, with a gate in front and its webhook inside.
// Needs KUBE_BIN: a directory with etcd, kube-apiserver, kube-controller-manager and kubectl.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SoftKey } from './softkey.ts';
const BIN = process.env.KUBE_BIN!, W = mkdtempSync(join(tmpdir(), 'agk-'));
const DIRECT = 'https://127.0.0.1:16443', GATE = 'https://127.0.0.1:4443', sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
const kubectl = (server: string, token: string, ...a: string[]) => new Promise<{ ok: boolean; out: string }>(r => execFile(join(BIN, 'kubectl'), ['--server', server, '--token', token, '--certificate-authority', join(W, 'ca.crt'), '--kubeconfig', '/dev/null', '--cache-dir', join(W, 'cache'), '--request-timeout', '10s', ...a], (e, o, err) => r({ ok: !e, out: o + err })));

test('Kubernetes behind the facade', { timeout: 100_000, skip: !BIN && 'set KUBE_BIN' }, async t => {
  const plane = spawn('dev/kubernetes-up.sh', [BIN, W], { stdio: 'inherit', detached: true }); t.after(() => { try { process.kill(-plane.pid!, 'SIGKILL'); } catch { /* gone */ } });
  const root = (...a: string[]) => kubectl(DIRECT, 'root-token', ...a), must = async (...a: string[]) => { const r = await root(...a); assert.ok(r.ok, r.out); return r.out; };
  for (let i = 0; i < 100 && !(await root('get', 'ns', 'kube-system')).ok; i++) await sleep(300);
  for (const a of ['create ns actiongate', 'create sa actiongate -n actiongate', 'create clusterrolebinding actiongate --clusterrole=cluster-admin --serviceaccount=actiongate:actiongate', 'create ns shop', 'create ns shop2', 'create ns shop3',
    'create rolebinding alice -n shop --clusterrole=edit --user=alice', 'create clusterrolebinding alice-view --clusterrole=view --user=alice', 'create clusterrolebinding mallory --clusterrole=cluster-admin --user=mallory']) await must(...a.split(' '));
  for (let i = 0; i < 60 && !((await root('auth', 'can-i', 'list', 'pods', '-n', 'shop', '--as=alice')).ok && (await root('get', 'sa', 'namespace-controller', '-n', 'kube-system')).ok); i++) await sleep(300);
  writeFileSync(join(W, 'gate-token'), (await must('create', 'token', 'actiongate', '-n', 'actiongate')).trim());

  // The gate's own process, in this one: the software keys are enrolled directly.
  Object.assign(process.env, { KUBE_WEBHOOK_SECRET: 'w'.repeat(32) });
  const example = JSON.parse(readFileSync('gate.openshift.example.json', 'utf8').replaceAll('certs/', W + '/').replace('https://api.cluster.example:6443', DIRECT).replace('https://gate.example:4444', 'https://127.0.0.1:4444'));
  example.facades[0].webhook.mode = 'enforce'; const file = join(W, 'c.json'); writeFileSync(file, JSON.stringify(example));
  const { loadConfig } = await import('../src/config.ts'), { Engine } = await import('../src/engine.ts'), { Store } = await import('../src/store.ts'), { facadeServer } = await import('../src/server.ts'), { guard, watchWebhook, webhookServer } = await import('../src/kubernetes.ts');
  const cfg = loadConfig(file), s = new Store(':memory:', 'ab'.repeat(32)), e = new Engine(cfg, s), f = cfg.facades[0], keys: Record<string, SoftKey> = {};
  for (const h of ['ana', 'ben', 'cy']) { const k = keys[h] = new SoftKey(); s.run('INSERT INTO holders VALUES(?,?,?)', h, h, '["requester","approver"]'); s.run(`INSERT INTO keys(id,holder,pubkey,counter,status,created) VALUES(?,?,?,0,'active',0)`, k.id, h, k.pub.toString('base64')); s.stampKey(k.id); }
  const fs = facadeServer(e, f).listen(4443, '127.0.0.1'), ws = webhookServer(e, f).listen(4444, '127.0.0.1'), check = guard(e, f); t.after(() => { for (const x of [fs, ws]) { x.close(); x.closeAllConnections(); } });
  for (let i = 0; i < 20 && !s.meta('webhook:openshift'); i++) { await check(); await sleep(300); } // New rights take a moment in a new cluster.
  assert.ok((await must('get', 'validatingwebhookconfiguration', 'actiongate')).includes('actiongate')); await sleep(1500);
  const sign = async (type: any, who: string, id: string) => { const b = await e.begin(type, who, [id]); await e.finish(b.cid, keys[who].answer(b.options)); await e.tick(); };
  const last = () => s.get('SELECT * FROM requests ORDER BY rowid DESC LIMIT 1'), alice = (...a: string[]) => kubectl(GATE, 'alice-token', ...a), mallory = (...a: string[]) => kubectl(DIRECT, 'mallory-token', ...a);
  const signed = async (...who: string[]) => { const id = last().id; await sign('request', who[0], id); for (const w of who.slice(1)) await sign('approve', w, id); const r = e.request(id); assert.equal(r.status, 'done', r.error); return r; };

  await t.test('daily work passes', async () => {
    for (const a of ['get pods -n shop', 'create configmap a -n shop --from-literal=x=1', 'create deployment web -n shop --image=nginx', 'scale deployment web -n shop --replicas=3', 'delete configmap a -n shop', 'auth can-i list pods']) { const r = await alice(...a.split(' ')); assert.ok(r.ok, `${a}: ${r.out}`); }
    assert.equal(last(), undefined);
  });
  await t.test('deleting a namespace needs two others, and kubectl says so', async () => {
    const r = await alice('delete', 'ns', 'shop2', '--wait=false'); assert.ok(!r.ok); assert.match(r.out, /Held by ActionGate.*Open http/); const x = JSON.parse(last().subject); assert.match(x.sentBy, /^alice from/);
    await sign('request', 'ana', last().id); await sign('approve', 'ben', last().id); assert.equal(last().status, 'pending'); await sign('approve', 'cy', last().id); assert.equal(last().status, 'done', last().error);
    for (let i = 0; i < 40 && (await root('get', 'ns', 'shop2')).ok; i++) await sleep(300); assert.ok(!(await root('get', 'ns', 'shop2')).ok, 'the cluster\'s own controllers can finish the job');
  });
  await t.test('a cluster admin who goes straight to the API server is stopped', async () => {
    for (const a of ['delete ns shop3 --wait=false', 'create clusterrolebinding evil --clusterrole=cluster-admin --user=eve', 'delete clusterrolebinding alice-view', 'create token namespace-controller -n kube-system', 'create rolebinding evil -n shop --clusterrole=admin --user=eve', 'patch clusterrole view -p {"metadata":{"labels":{"x":"y"}}}']) { const r = await mallory(...a.split(' ')); assert.ok(!r.ok, a); assert.match(r.out, /ActionGate/, a + r.out); }
    assert.ok((await root('get', 'ns', 'shop3')).ok); assert.ok(s.get(`SELECT count(*) n FROM audit WHERE type='bypass-refused' AND alert=1`).n >= 6);
  });
  await t.test('the gate\'s own token opens nothing without a signed action', async () => {
    const r = await kubectl(DIRECT, readFileSync(join(W, 'gate-token'), 'utf8'), 'delete', 'ns', 'shop3', '--wait=false'); assert.ok(!r.ok); assert.match(r.out, /ActionGate/);
  });
  await t.test('an editor cannot take over a node, on either way in, and the rule comes back', async () => {
    const pod = (spec: object) => { writeFileSync(join(W, 'pod.json'), JSON.stringify({ apiVersion: 'v1', kind: 'Pod', metadata: { name: 'take' }, spec })); return join(W, 'pod.json'); };
    const c = { name: 'c', image: 'x' }, make = (spec: object, who = alice, ns = 'shop') => who('create', '-n', ns, '-f', pod(spec), '--dry-run=server');
    const bad = [{ hostPID: true, containers: [c] }, { hostNetwork: true, containers: [c] }, { containers: [{ ...c, securityContext: { privileged: true } }] }, { containers: [c], volumes: [{ name: 'h', hostPath: { path: '/' } }] },
      { containers: [c], initContainers: [{ ...c, name: 'i', securityContext: { capabilities: { add: ['SYS_ADMIN'] } } }] }, { containers: [{ ...c, ports: [{ containerPort: 80, hostPort: 80 }] }] }];
    for (let i = 0; i < 40 && (await make(bad[0])).ok; i++) await sleep(300); // The API server takes a moment to load a new rule.
    for (const spec of bad) for (const who of [alice, mallory]) { const r = await make(spec, who); assert.ok(!r.ok, JSON.stringify(spec)); assert.match(r.out, /ActionGate: a pod here may not have/); }
    const fine = await make({ containers: [c] }); assert.ok(fine.ok, fine.out); assert.ok((await make(bad[0], mallory, 'kube-system')).ok, 'the cluster\'s own parts still work');
    assert.ok((await mallory('delete', 'validatingadmissionpolicybinding', 'actiongate-pods')).ok); await check();
    for (let i = 0; i < 40 && (await make(bad[0])).ok; i++) await sleep(300); assert.ok(!(await make(bad[0])).ok); assert.ok(s.get(`SELECT 1 FROM audit WHERE type='pod-policy-removed' AND alert=1`));
    assert.match(s.get(`SELECT data FROM audit WHERE type='can-switch-off-the-gate'`).data, /User mallory/);
  });
  await t.test('somebody who is not named cannot put anything before the approvers', async () => {
    const before = s.get('SELECT count(*) n FROM requests').n, r = await kubectl(GATE, 'nina-token', 'delete', 'ns', 'shop3', '--wait=false'); assert.ok(!r.ok); assert.match(r.out, /may not ask/); assert.equal(s.get('SELECT count(*) n FROM requests').n, before);
  });
  await t.test('many deletes one by one are noticed and held', async () => {
    f.watch = { minutes: 10, alert: 3, hold: 6 }; // alice removed one object already, in the daily work
    for (let i = 0; i < 7; i++) await must('create', 'configmap', `c${i}`, '-n', 'shop');
    const got: boolean[] = []; for (let i = 0; i < 6; i++) got.push((await alice('delete', 'configmap', `c${i}`, '-n', 'shop')).ok);
    assert.deepEqual(got, [true, true, true, true, true, false]); assert.ok(s.get(`SELECT 1 FROM audit WHERE type='many-removals' AND alert=1`)); assert.match(JSON.parse(last().subject).sentBy, /after 6 other removals/);
    await signed('ana', 'ben'); assert.ok(!(await root('get', 'configmap', 'c5', '-n', 'shop')).ok);
  });
  await t.test('a removed webhook is back at once, and a new webhook of somebody else is reported', async () => {
    const stop = watchWebhook(e, f, check); t.after(stop); await sleep(1500);
    assert.ok((await mallory('delete', 'validatingwebhookconfiguration', 'actiongate')).ok); const at = Date.now();
    while (!(await root('get', 'validatingwebhookconfiguration', 'actiongate')).ok) { assert.ok(Date.now() - at < 3000, 'still missing'); await sleep(50); }
    console.log(`# webhook back within ${Date.now() - at} ms`); stop();
    writeFileSync(join(W, 'm.json'), JSON.stringify({ apiVersion: 'admissionregistration.k8s.io/v1', kind: 'MutatingWebhookConfiguration', metadata: { name: 'theirs' }, webhooks: [{ name: 'x.theirs.example', admissionReviewVersions: ['v1'], sideEffects: 'None', failurePolicy: 'Ignore', clientConfig: { url: 'https://127.0.0.1:1/' }, rules: [{ apiGroups: ['nothing'], apiVersions: ['v1'], resources: ['nothing'], operations: ['CREATE'] }] }] }));
    await must('create', '-f', join(W, 'm.json')); await check(); assert.ok(s.get(`SELECT 1 FROM audit WHERE type='admission-webhooks-changed' AND alert=1`));
  });
  await t.test('grant and undo', async () => {
    const r = await alice('create', 'clusterrolebinding', 'temp', '--clusterrole=view', '--user=eve'); assert.match(r.out, /Held/); const d = await signed('ana', 'ben'); assert.ok((await root('get', 'clusterrolebinding', 'temp')).ok);
    const u = e.undo(d.id, 'ana'); await sign('request', 'ana', u.id); assert.equal(e.request(u.id).status, 'done', e.request(u.id).error); assert.ok(!(await root('get', 'clusterrolebinding', 'temp')).ok);
  });
  await t.test('ways around the facade are closed', async () => {
    const h = { authorization: 'Bearer mallory-token', 'content-type': 'application/json' }, go = async (p: string, o: any = {}) => { const r = await new Promise<any>((ok, no) => import('node:https').then(({ request }) => { const q = request(GATE + p, { method: 'GET', ca: readFileSync(join(W, 'ca.crt')), ...o, headers: { ...h, ...o.headers } }, x => { let b = ''; x.on('data', c => b += c); x.on('end', () => ok({ status: x.statusCode, b })); }); q.on('upgrade', () => ok({ status: 101 })); q.on('error', no); q.end(o.body); })); return r; };
    assert.match((await go('/api/v1/namespaces/kube-system', { headers: { 'impersonate-user': 'system:apiserver' } })).b, /impersonation/);
    assert.match((await go('/api/v1/nodes/n1/proxy/run')).b, /own API/);
    assert.match((await go('/api/v1/namespaces/kube-system/pods/x/exec?command=sh', { headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', 'sec-websocket-key': 'eA==' } })).b, /system namespace/);
    assert.match((await go('/api/v1/namespaces/kube-system/serviceaccounts/namespace-controller/token', { method: 'POST', body: '{}' })).b, /get around/);
    assert.match((await go('/api/v1/namespaces/actiongate/pods', { method: 'POST', body: '{"kind":"Pod","metadata":{"name":"thief"}}' })).b, /Held/);
    const yaml = 'kind: ClusterRoleBinding\napiVersion: rbac.authorization.k8s.io/v1\nmetadata: {name: evil-yaml}\nroleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}\nsubjects: [{kind: User, name: eve, apiGroup: rbac.authorization.k8s.io}]';
    assert.match((await go('/apis/rbac.authorization.k8s.io/v1/clusterrolebindings', { method: 'POST', body: yaml, headers: { 'content-type': 'application/yaml' } })).b, /Held/); assert.equal(JSON.parse(last().subject).body.subjects[0].name, 'eve', 'approvers see who gets the rights');
    writeFileSync(join(W, 'y.yaml'), yaml); assert.match((await alice('apply', '--server-side', '-f', join(W, 'y.yaml'))).out, /ActionGate/); assert.ok(!(await root('get', 'clusterrolebinding', 'evil-yaml')).ok);
    assert.match((await go('/api/v1/namespaces/shop3', { method: 'DELETE', headers: { authorization: 'Bearer wrong' } })).b, /sign in/);
    const w = await go('/api/v1/namespaces/shop/configmaps?watch=1&timeoutSeconds=2', { headers: { connection: 'Upgrade', upgrade: 'websocket', 'sec-websocket-version': '13', origin: 'https://127.0.0.1:4443', 'sec-websocket-key': 'dGhlIHNhbXBsZSBub25jZQ==' } }); assert.equal(w.status, 101, w.b);
  });
  await t.test('removing or narrowing the webhook is noticed and repaired', async () => {
    assert.ok((await mallory('delete', 'validatingwebhookconfiguration', 'actiongate')).ok, 'Kubernetes itself does not protect it'); await check(); assert.ok((await root('get', 'validatingwebhookconfiguration', 'actiongate')).ok); assert.ok(s.get(`SELECT 1 FROM audit WHERE type='webhook-removed' AND alert=1`));
    assert.ok((await mallory('patch', 'validatingwebhookconfiguration', 'actiongate', '--type=json', '-p', '[{"op":"add","path":"/webhooks/0/namespaceSelector","value":{"matchLabels":{"never":"x"}}}]')).ok); await check();
    assert.ok(!(await must('get', 'validatingwebhookconfiguration', 'actiongate', '-o', 'json')).includes('"never"')); assert.ok(s.get(`SELECT 1 FROM audit WHERE type='webhook-changed' AND alert=1`));
  });
});
