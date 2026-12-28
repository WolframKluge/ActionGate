import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Engine, rolesConflict } from '../src/engine.ts';
import { facadeServer } from '../src/server.ts';
import { ambiguousPath, onlyChanges } from '../src/rules.ts';
import { Store } from '../src/store.ts';
import { SoftKey } from './softkey.ts';

process.env.T = 'gate-credential';
async function world(caps = { hour: 3, day: 10 }, gate: any = {}) {
  const users = new Map<string, any>(Array.from({ length: 12 }, (_, i) => [`u${i}`, { id: `u${i}`, name: `User ${i}`, enabled: true }]));
  const calls: { method: string; url: string; auth?: string; body: string; headers: any }[] = []; let breakAt = '';
  const up = http.createServer(async (q, r) => {
    let body = ''; for await (const c of q) body += c;
    calls.push({ method: q.method!, url: q.url!, auth: q.headers.authorization, body, headers: q.headers });
    const id = q.url!.split('?')[0].split('/')[2], u = users.get(id);
    if (q.url === '/me') return void r.writeHead(q.headers.authorization ? 200 : 401).end('{"name":"caller"}');
    if (q.url === '/html') return void r.writeHead(200, { 'content-type': 'text/html' }).end('<html><head></head></html>');
    if (id === breakAt && q.method === 'DELETE') return void r.writeHead(409).end('{}');
    if (q.method === 'GET') return void r.writeHead(u ? 200 : 404).end(JSON.stringify(u ?? {}));
    if (q.method === 'DELETE') users.delete(id); else if (q.method === 'PUT' || q.method === 'POST') { const j = JSON.parse(body || '{}'); users.set(j.id ?? id, { ...u, ...j }); }
    r.writeHead(200).end('{"ok":true}');
  });
  await new Promise<void>(r => up.listen(0, '127.0.0.1', r));
  const base = { path: '/users/{user}', snapshot: { user: '/users/{user}' }, title: '{user.name}' };
  const cfg: any = { hash: 'x', publicUrl: 'http://localhost:4100', listen: 0, db: ':memory:', caps, approvalTtlSeconds: 3600, facades: [{
    name: 'dir', listen: 0, caller: { method: 'GET', path: '/me', user: 'name' }, upstream: `http://127.0.0.1:${(up.address() as AddressInfo).port}`, hook: true, credential: { type: 'header', name: 'authorization', env: 'T' }, allow: [{ method: 'POST', path: '/login' }],
    gate: [{ id: 'off', label: 'Disable', containment: true, method: 'PUT', approvals: 0, overCapApprovals: 1, onlyChanges: { snapshot: 'user', fields: { enabled: false } }, ...base },
      { id: 'del', label: 'Delete', method: 'DELETE', approvals: 1, overCapApprovals: 2, undo: { approvals: 1, method: 'POST', path: '/users/{user.id}', body: { $from: 'user' } }, ...base, ...gate }],
    default: { id: 'other', label: 'Other', approvals: 1, overCapApprovals: 2 } }] };
  const s = new Store(':memory:', 'ab'.repeat(32)), e = new Engine(cfg, s), keys: Record<string, SoftKey> = {};
  for (const [h, roles] of Object.entries({ ana: ['requester', 'approver'], ben: ['requester', 'approver'], cy: ['approver'], dot: ['duty'], eve: ['engineer'] })) {
    const k = keys[h] = new SoftKey(); s.run('INSERT INTO holders VALUES(?,?,?)', h, h, JSON.stringify(roles));
    s.run(`INSERT INTO keys(id,holder,pubkey,counter,status,created) VALUES(?,?,?,0,'active',0)`, k.id, h, k.pub.toString('base64')); s.stampKey(k.id);
  }
  const f = facadeServer(e, cfg.facades[0]); await new Promise<void>(r => f.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${(f.address() as AddressInfo).port}`;
  const call = async (method: string, path: string, body?: any, headers = {}) => { const r = await fetch(url + path, { method, body: body && JSON.stringify(body), headers: { 'content-type': 'application/json', authorization: 'caller-token', ...headers }, redirect: 'manual' }); return { status: r.status, j: await r.json().catch(() => null) as any }; };
  const sign = async (type: any, who: string, ...ids: string[]) => { const b = await e.begin(type, who, ids); await e.finish(b.cid, keys[who].answer(b.options)); await e.tick(); };
  const st = (id: string) => e.request(id).status;
  return { users, calls, e, s, keys, call, sign, st, url, port: (f.address() as AddressInfo).port, breakAt: (x: string) => { breakAt = x; }, close: () => { up.close(); f.close(); up.closeAllConnections(); f.closeAllConnections(); } };
}
const it = (name: string, fn: (w: Awaited<ReturnType<typeof world>>) => Promise<void>, caps?: any, gate?: any) => test(name, async () => { const w = await world(caps, gate); try { await fn(w); } finally { w.close(); } });

it('reads and allowed writes pass with the caller\'s own credential', async w => {
  assert.equal((await w.call('GET', '/users/u1')).status, 200); assert.equal(w.calls.at(-1)!.auth, 'caller-token');
  assert.equal((await w.call('POST', '/login', {})).status, 200);
});
it('containment needs the requester\'s own key and nobody else', async w => {
  const h = await w.call('PUT', '/users/u1', { enabled: false }); assert.equal(h.status, 403); assert.equal(w.users.get('u1').enabled, true);
  await w.sign('request', 'ana', h.j.request); assert.equal(w.st(h.j.request), 'done'); assert.equal(w.users.get('u1').enabled, false); assert.equal(w.calls.at(-1)!.auth, 'gate-credential');
});
it('a light rule cannot carry a second change, not even with duplicate keys', async w => {
  const h = await w.call('PUT', '/users/u1', { enabled: false, name: 'x' }); await w.sign('request', 'ana', h.j.request);
  assert.equal(w.st(h.j.request), 'pending');
  const r = await (await fetch(w.url + '/users/u2', { method: 'PUT', headers: { 'content-type': 'application/json', authorization: 'x' }, body: '{"name":"evil","name":"User 2","enabled":false}' })).json() as any;
  await w.sign('request', 'ana', r.request); assert.equal(w.st(r.request), 'done'); assert.ok(!w.calls.at(-1)!.body.includes('evil'));
});
it('deleting needs a second person, and never the requester', async w => {
  const { j } = await w.call('DELETE', '/users/u1'); await w.sign('request', 'ana', j.request); assert.ok(w.users.has('u1'));
  await assert.rejects(w.sign('approve', 'ana', j.request), /your own/); await assert.rejects(w.sign('approve', 'dot', j.request), /role/);
  await w.sign('approve', 'ben', j.request); assert.equal(w.st(j.request), 'done'); assert.ok(!w.users.has('u1'));
  assert.equal(w.e.outcome(j.request, j.claim).response.status, 200); assert.throws(() => w.e.outcome(j.request, 'wrong'));
});
it('unknown writes are held', async w => { assert.equal((await w.call('POST', '/brand-new-api', { all: true })).status, 403); assert.ok(!w.calls.some(c => c.url === '/brand-new-api')); });
it('overrides and disguised paths do not get through', async w => {
  await w.call('POST', '/login', {}, { 'x-http-method-override': 'DELETE', 'x-original-url': '/users/u1' });
  assert.equal(w.calls.at(-1)!.headers['x-http-method-override'], undefined); assert.equal(w.calls.at(-1)!.headers['x-original-url'], undefined);
  assert.equal((await w.call('GET', '/users/u1?_method=DELETE')).status, 400);
  // Raw sockets, because fetch would tidy these paths up.
  for (const p of ['//users/u1', '/login/../users/u1', '/login%2f..%2fusers', '/%75sers/u1', '/login;/x', 'http://other/users/u1']) {
    const status = await new Promise(ok => http.request({ port: w.port, method: 'POST', path: p, headers: { authorization: 'x' } }, r => { r.resume(); ok(r.statusCode); }).end()); assert.equal(status, 400, p);
  }
  assert.equal((await w.call('DELETE', '/users/u1/')).j.error, 'actiongate_signature_required');
});
it('past the cap a single person stops, across separate requests', async w => {
  const ids: string[] = []; for (let i = 0; i < 4; i++) { const { j } = await w.call('PUT', `/users/u${i}`, { enabled: false }); ids.push(j.request); await w.sign('request', 'ana', j.request); }
  assert.deepEqual(ids.map(w.st), ['done', 'done', 'done', 'pending']); assert.equal(w.users.get('u3').enabled, true);
  await w.sign('approve', 'ben', ids[3]); assert.equal(w.users.get('u3').enabled, false);
});
it('one signature can cover a batch, which counts as a whole', async w => {
  const ids: string[] = []; for (let i = 0; i < 5; i++) ids.push((await w.call('DELETE', `/users/u${i}`)).j.request);
  await w.sign('request', 'ana', ...ids); assert.deepEqual(ids.map(x => w.e.request(x).needed), [1, 1, 1, 2, 2]);
  await w.sign('approve', 'ben', ...ids); assert.equal(w.users.size, 9); await w.sign('approve', 'cy', ...ids.slice(3)); assert.equal(w.users.size, 7);
});
it('a batch stops at its first failure', async w => {
  const ids: string[] = []; for (let i = 0; i < 3; i++) ids.push((await w.call('DELETE', `/users/u${i}`)).j.request);
  w.breakAt('u1'); await w.sign('request', 'ana', ...ids); await w.sign('approve', 'ben', ...ids);
  assert.deepEqual(ids.map(w.st), ['done', 'failed', 'stopped']); assert.ok(w.users.has('u2'));
});
it('undo needs two people and puts the old values back', async w => {
  const { j } = await w.call('DELETE', '/users/u1'); await w.sign('request', 'ana', j.request); await w.sign('approve', 'ben', j.request);
  const u = w.e.undo(j.request, 'ana'); await w.sign('request', 'ana', u.id); assert.ok(!w.users.has('u1'));
  await w.sign('approve', 'ben', u.id); assert.deepEqual(w.users.get('u1'), { id: 'u1', name: 'User 1', enabled: true }); assert.throws(() => w.e.undo(j.request, 'ana'));
});
it('freeze stops approved work, and two other people lift it', async w => {
  const { j } = await w.call('DELETE', '/users/u1'); await w.sign('request', 'ana', j.request); await w.sign('approve', 'ben', j.request); assert.equal(w.st(j.request), 'approved');
  await w.sign('freeze', 'dot'); w.s.run('UPDATE requests SET run_at=0'); await w.e.tick(); assert.ok(w.users.has('u1'));
  assert.equal((await w.call('DELETE', '/users/u2')).status, 423); assert.equal((await w.call('GET', '/users/u2')).status, 200);
  await assert.rejects(w.sign('unfreeze', 'dot')); await w.sign('unfreeze', 'ana'); await assert.rejects(w.sign('unfreeze', 'ana')); assert.ok(w.e.frozen());
  await w.sign('unfreeze', 'ben'); assert.ok(!w.users.has('u1'));
}, undefined, { holdSeconds: 3600 });
it('rows edited in the database run nothing', async w => {
  const { j: a } = await w.call('DELETE', '/users/u1'), { j: b } = await w.call('DELETE', '/users/u2'), { j: c } = await w.call('DELETE', '/users/u3');
  w.s.run(`UPDATE requests SET status='approved', run_at=0, requester='ana', batch='a' WHERE id=?`, a.request);
  await w.sign('request', 'ana', b.request); w.s.run(`UPDATE requests SET status='approved', needed=0, run_at=0 WHERE id=?`, b.request);
  await w.sign('request', 'ana', c.request); w.s.run(`UPDATE requests SET subject=replace(subject,'u3','u4') WHERE id=?`, c.request); await assert.rejects(w.sign('approve', 'ben', c.request), /changed/);
  await w.e.tick(); assert.deepEqual([w.st(a.request), w.st(b.request)], ['stopped', 'stopped']); assert.equal(w.users.size, 12);
});
it('stops when the target changed after signing', async w => {
  const { j } = await w.call('DELETE', '/users/u1'); await w.sign('request', 'ana', j.request); w.users.get('u1').name = 'Somebody else';
  await w.sign('approve', 'ben', j.request); assert.equal(w.st(j.request), 'stopped'); assert.ok(w.users.has('u1'));
});
it('refuses replayed, foreign and unverified signatures', async w => {
  const { j } = await w.call('PUT', '/users/u1', { enabled: false }), b = await w.e.begin('request', 'ana', [j.request]), ans = w.keys.ana.answer(b.options);
  await assert.rejects(w.e.finish((await w.e.begin('request', 'ana', [j.request])).cid, ans), /refused/);
  for (const o of [{ origin: 'http://evil.test' }, { uv: false }]) { const x = await w.e.begin('request', 'ana', [j.request]); await assert.rejects(w.e.finish(x.cid, w.keys.ana.answer(x.options, o)), /refused/); }
  const y = await w.e.begin('request', 'ana', [j.request]); await assert.rejects(w.e.finish(y.cid, w.keys.ben.answer(y.options)), /somebody else/);
  await assert.rejects(w.e.finish(b.cid + 'x', ans), /expired/); assert.equal(w.st(j.request), 'draft');
});
it('a revoked approver no longer counts', async w => {
  const { j } = await w.call('DELETE', '/users/u1'); await w.sign('request', 'ana', j.request); await w.sign('approve', 'ben', j.request);
  w.s.run(`UPDATE keys SET status='revoked' WHERE holder='ben'`); w.s.stampKey(w.keys.ben.id); w.s.run('UPDATE requests SET run_at=0'); await w.e.tick(); assert.equal(w.st(j.request), 'stopped');
}, undefined, { holdSeconds: 3600 });
it('the record shows edits, and holds no secrets', async w => {
  const { j } = await w.call('PUT', '/users/u1/reset-password', { value: 'hunter2', temporary: true });
  assert.ok(!JSON.stringify([w.s.all('SELECT * FROM requests'), w.s.all('SELECT * FROM audit')]).includes('hunter2')); assert.equal(JSON.parse(w.e.request(j.request).subject).body.value, '[hidden]');
  assert.equal(w.s.verifyAudit(), null); w.s.run(`UPDATE audit SET data='{}' WHERE seq=2`); assert.equal(w.s.verifyAudit(), 2);
});
it('strangers cannot place a request, or learn what exists', async w => {
  for (const u of ['u1', 'nobody']) assert.equal((await fetch(`${w.url}/users/${u}`, { method: 'DELETE' })).status, 401);
  assert.equal(w.s.all('SELECT * FROM requests').length, 0); assert.ok(!w.calls.some(c => c.auth === 'gate-credential'));
  const { j } = await w.call('DELETE', '/users/u1'); assert.match(JSON.parse(w.e.request(j.request).subject).sentBy, /^caller from/);
});
it('a key or role planted in the database is refused', async w => {
  const evil = new SoftKey(); w.s.run(`INSERT INTO holders VALUES('mal','mal','["requester","approver"]')`);
  w.s.run(`INSERT INTO keys(id,holder,pubkey,counter,status,created) VALUES(?,'mal',?,0,'active',0)`, evil.id, evil.pub.toString('base64')); w.keys.mal = evil;
  const { j } = await w.call('DELETE', '/users/u1'); await assert.rejects(w.sign('request', 'mal', j.request), /outside the gate|unknown/);
  w.s.run(`UPDATE holders SET roles='["approver"]' WHERE id='dot'`); await w.sign('request', 'ana', j.request); await assert.rejects(w.sign('approve', 'dot', j.request), /outside the gate/); assert.ok(w.users.has('u1'));
});
it('a freeze does not stop containment, but does stop its undo', async w => {
  const { j } = await w.call('PUT', '/users/u1', { enabled: false }); await w.sign('freeze', 'dot'); await w.sign('request', 'ana', j.request); assert.equal(w.users.get('u1').enabled, false);
  assert.equal((await w.call('DELETE', '/users/u2')).status, 423);
});
it('the gate\'s session cookie does not reach the system behind', async w => {
  await w.call('GET', '/users/u1', undefined, { cookie: 'a=1; ag=stolen; b=2' }); assert.equal(w.calls.at(-1)!.headers.cookie, 'a=1; b=2');
});
it('undo refuses to run without a full address', async w => {
  const { j } = await w.call('DELETE', '/users/u1'); await w.sign('request', 'ana', j.request); await w.sign('approve', 'ben', j.request);
  assert.throws(() => w.e.undo(j.request, 'ana'), /no value/);
}, undefined, { undo: { approvals: 1, method: 'DELETE', path: '/things/{body.metadata.name}' } });
it('adds the prompt to pages', async w => assert.match(await (await fetch(w.url + '/html', { headers: { accept: 'text/html' } })).text(), /__actiongate\/hook\.js/));
test('rule helpers', () => {
  assert.ok(rolesConflict(['requester', 'engineer'])); assert.ok(!rolesConflict(['requester', 'approver']));
  assert.equal(ambiguousPath('/a/b%20c'), null); assert.ok(ambiguousPath('/a/%2E%2e/b')); assert.ok(!onlyChanges({ enabled: false }, { enabled: false }, { enabled: false }));
});
