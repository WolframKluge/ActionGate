import { codeOf } from './action.ts';
import { isIP } from 'node:net';
import http from 'node:http';
import https from 'node:https';
import { readFileSync } from 'node:fs';
import type { Duplex } from 'node:stream';
import { generateRegistrationOptions, verifyRegistrationResponse } from '@simplewebauthn/server';
import type { Facade } from './config.ts';
import { Engine, Refused } from './engine.ts';
import { candidates, removes } from './rules.ts';
import { id, sha256 } from './store.ts';

const MAX_BODY = 2 * 1024 * 1024;
const HOP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'content-length', 'expect']);
// Headers that let a caller tell the system behind us a different method or path than the rules saw.
const OVERRIDE = /^x-(http-method|http-method-override|method-override|original-url|rewrite-url|original-uri)$|^x-forwarded-|^forwarded$/;
const noSession = (c: string) => c.split(/;\s*/).filter(p => !p.startsWith('ag=')).join('; ');
const pub = (f: string) => readFileSync(new URL(`../public/${f}`, import.meta.url));

async function readBody(req: http.IncomingMessage, max = MAX_BODY): Promise<Buffer> {
  const parts: Buffer[] = []; let n = 0;
  for await (const c of req) { n += c.length; if (n > max) throw new Refused('body too large', 413); parts.push(c); }
  return Buffer.concat(parts);
}
const json = (res: http.ServerResponse, status: number, body: unknown, headers: http.OutgoingHttpHeaders = {}) =>
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers }).end(JSON.stringify(body));

// ---- The facade: same address and same interface as the system behind it -----------------------
export function facadeServer(e: Engine, f: Facade) {
  const up = new URL(f.upstream), lib = up.protocol === 'https:' ? https : http, hook = pub('hook.js');
  // Node would otherwise check the certificate of the system against the name in the caller's Host header, which is ours.
  const servername = isIP(up.hostname) ? '' : up.hostname;
  const kube = f.kind === 'kubernetes';
  const handler: http.RequestListener = async (req, res) => {
    try {
      const url = req.url!, path = url.split('?')[0], method = req.method!;
      if (path === '/__actiongate/hook.js') return void res.writeHead(200, { 'content-type': 'text/javascript', 'cache-control': 'no-cache' }).end(hook);
      const poll = /^\/__actiongate\/requests\/([\w-]+)$/.exec(path);
      if (poll) return json(res, 200, e.outcome(poll[1], String(req.headers['x-actiongate-claim'] ?? '')));
      if (path.startsWith('/__actiongate')) throw new Refused('not found', 404);
      if (/[?&](_method|%5fmethod)=/i.test(url)) throw new Refused('method override in the query', 400);

      refuseImpersonation(f, req);
      const headers: Record<string, string> = {}, drop = new Set(String(req.headers.connection ?? '').toLowerCase().split(',').map(s => s.trim()));
      for (const [k, v] of Object.entries(req.headers)) if (v !== undefined && !HOP.has(k) && !drop.has(k) && !OVERRIDE.test(k)) headers[k] = Array.isArray(v) ? v.join(', ') : v;
      const safe = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
      const raw = await readBody(req); let text = raw.length ? raw.toString('utf8') : null;
      // Our own session must never reach the system behind us.
      if (headers.cookie) { headers.cookie = noSession(headers.cookie); if (!headers.cookie) delete headers.cookie; }
      // Before anything is read with the gate's own rights, know who asks.
      let who: Awaited<ReturnType<Engine['caller']>> | null = null; const ask = async () => who ??= await e.caller(f, headers, req.socket.remoteAddress ?? '?');
      const plain = safe && !candidates(method, path, f.gate).length;
      if (!plain && !f.allow.some(a => candidates(method, path, [a]).length && !candidates(method, path, f.gate).length)) await ask();
      let m: Awaited<ReturnType<Engine['inspect']>> = await e.inspect(f, method, url, headers, text), note = '';
      // Allowed removals are counted for each person. A dry run removes nothing; only Kubernetes knows that word.
      if (m.kind === 'pass' && removes(f, method, path) && !(kube && /[?&]dryRun=All(&|$)/.test(url))) {
        const n = await e.removal(f, (await ask()).name);
        if (n.hold) { m = { kind: 'gate', rule: { ...f.default, method, path: url }, params: {}, snapshot: {} }; note = `, after ${n.count - 1} other removals in ${n.minutes} minutes`; }
      }
      if (m.kind === 'refuse') { e.s.audit('refused', { facade: f.name, method, url: url.slice(0, 300), reason: m.reason }, true); throw new Refused(`Refused: ${m.reason}`, 400); }
      if (m.kind === 'gate') {
        const asker = await ask();
        if (!asker.may) { e.s.audit('refused', { facade: f.name, method, url: url.slice(0, 300), who: asker.who, reason: 'may not ask for critical actions' }, true); throw new Refused('you may not ask for critical actions here', 403); }
        const isJson = () => { try { JSON.parse(text!); return true; } catch { return false; } };
        if (kube && text && !isJson()) { text = await e.readable(f, method, url, headers['content-type'] ?? '', raw); headers['content-type'] = 'application/json'; }
        else if (text && !Buffer.from(text, 'utf8').equals(raw)) throw new Refused('a critical action must have a text body', 415);
        const h = e.hold(f, m.rule, m.params, { method, url, headers, body: text }, m.snapshot ?? {}, asker.who + note);
        if (req.headers['sec-fetch-mode'] === 'navigate') return void res.writeHead(303, { location: h.url }).end();
        const kubeStatus = kube && status(403, `Held by ActionGate: "${h.label}" needs a signature. Open ${h.url} - it runs from there, so do not send it again.`);
        return json(res, 403, { ...kubeStatus, error: 'actiongate_signature_required', errorMessage: `Held by ActionGate: "${h.label}" needs a security key. Open ${h.url}`, request: h.id, claim: h.claim, approvalUrl: h.url, statusUrl: `/__actiongate/requests/${h.id}` },
          { 'x-actiongate-request': h.id });
      }

      const wantsHtml = !!f.hook && safe && /text\/html/.test(headers.accept ?? '');
      if (wantsHtml) headers['accept-encoding'] = 'identity';
      if (raw.length) headers['content-length'] = String(raw.length); else if (!safe) headers['content-length'] = '0';
      const out = lib.request({ protocol: up.protocol, hostname: up.hostname, servername, port: up.port, method, path: url, headers: { ...headers, 'x-forwarded-for': req.socket.remoteAddress ?? '', 'x-forwarded-host': headers.host ?? '' } }, r => {
        const h: http.OutgoingHttpHeaders = {}; for (const [k, v] of Object.entries(r.headers)) if (v !== undefined && (!HOP.has(k) || k === 'content-length')) h[k] = v;
        if (wantsHtml && /text\/html/.test(String(r.headers['content-type'])) && !r.headers['content-encoding']) {
          const parts: Buffer[] = []; r.on('data', c => parts.push(c)); r.on('error', () => res.destroy());
          r.on('end', () => {
            const page = Buffer.concat(parts).toString('latin1').replace(/<head[^>]*>/i, t => `${t}<script src="/__actiongate/hook.js"></script>`);
            delete h['content-length']; delete h.etag; res.writeHead(r.statusCode!, h).end(Buffer.from(page, 'latin1'));
          });
        } else { res.writeHead(r.statusCode!, h); r.on('error', () => res.destroy()); r.pipe(res); }
      });
      out.setTimeout(kube ? 0 : 120_000, // Kubernetes watches can be silent for a long time.
        () => out.destroy(new Error('timeout')));
      out.on('error', x => { if (!res.destroyed) console.error(`${f.name} cannot be reached: ${x.message}`); if (!res.headersSent) json(res, 502, { error: 'upstream_unreachable' }); else res.destroy(); });
      res.on('close', () => { if (!res.writableFinished) out.destroy(); });
      out.end(raw);
    } catch (x) { fail(res, x, kube); }
  };
  const server = f.tls ? https.createServer({ cert: readFileSync(f.tls.cert), key: readFileSync(f.tls.key) }, handler) : http.createServer(handler);
  // WebSockets carry watches, logs and shells. They pass the same rules, but cannot be held: a rule that would hold one refuses it.
  server.on('upgrade', async (req: http.IncomingMessage, socket: Duplex, head: Buffer) => {
    const no = (code: number, m: string) => socket.end(`HTTP/1.1 ${code} Refused\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n${JSON.stringify(status(code, m))}`);
    socket.on('error', () => socket.destroy());
    try {
      if (/[?&](_method|%5fmethod)=/i.test(req.url!) || req.url!.startsWith('/__actiongate')) return no(400, 'not possible here');
      refuseImpersonation(f, req);
      const headers = Object.fromEntries(Object.entries(req.headers).filter(([k, v]) => v !== undefined && !OVERRIDE.test(k)).map(([k, v]) => [k, k === 'cookie' ? noSession(String(v)) : Array.isArray(v) ? v.join(', ') : v!]));
      const m = await e.inspect(f, req.method!, req.url!, headers, null);
      if (m.kind !== 'pass') { e.s.audit('refused', { facade: f.name, method: req.method, url: req.url!.slice(0, 300), reason: 'interactive session' }, true); return no(403, `Refused by ActionGate: ${m.kind === 'refuse' ? m.reason : 'an interactive session cannot be held for approval'}`); }
      const out = lib.request({ protocol: up.protocol, hostname: up.hostname, servername, port: up.port, method: req.method, path: req.url, headers });
      out.on('upgrade', (r, upstream, first) => {
        socket.write(`HTTP/1.1 101 Switching Protocols\r\n${pairs(r.rawHeaders)}\r\n`); if (first.length) socket.write(first); if (head.length) upstream.write(head);
        upstream.on('error', () => socket.destroy()); socket.on('close', () => upstream.destroy()); upstream.on('close', () => socket.destroy()); upstream.pipe(socket).pipe(upstream);
      });
      out.on('response', r => { const b: Buffer[] = []; r.on('data', c => b.push(c)); r.on('end', () => { const t = Buffer.concat(b); socket.end(Buffer.concat([Buffer.from(`HTTP/1.1 ${r.statusCode} ${r.statusMessage}\r\ncontent-type: ${r.headers['content-type'] ?? 'text/plain'}\r\ncontent-length: ${t.length}\r\nconnection: close\r\n\r\n`), t])); }); });
      out.on('error', () => socket.destroy()); out.end();
    } catch (x: any) { no(x instanceof Refused ? x.status : 500, x instanceof Refused ? x.message : 'internal error'); }
  });
  return server;
}
const pairs = (raw: string[]) => { let s = ''; for (let i = 0; i < raw.length; i += 2) s += `${raw[i]}: ${raw[i + 1]}\r\n`; return s; };
/** An error in the form that kubectl and oc print. */
const status = (code: number, message: string) => ({ kind: 'Status', apiVersion: 'v1', metadata: {}, status: 'Failure', reason: code === 403 ? 'Forbidden' : code === 404 ? 'NotFound' : 'BadRequest', code, message });
/** Acting as somebody else would hide who asks, and could borrow a controller's exemption. */
function refuseImpersonation(f: Facade, req: http.IncomingMessage) {
  if (f.kind === 'kubernetes' && Object.keys(req.headers).some(k => k.startsWith('impersonate-'))) { throw new Refused('impersonation is not possible through ActionGate'); }
}
// Anything unexpected ends here, and nothing is forwarded: the facade fails closed.
function fail(res: http.ServerResponse, x: any, kube = false) {
  if (!(x instanceof Refused)) console.error(x);
  if (res.headersSent) return void res.destroy();
  const m = x instanceof Refused ? x.message : 'internal error'; json(res, x instanceof Refused ? x.status : 500, { ...(kube && status(x instanceof Refused ? x.status : 500, `ActionGate: ${m}`)), error: 'actiongate_refused', errorMessage: m, ...(!kube && { message: m }) });
}

// ---- The approval console, on an address of its own ---------------------------------------------
const STATIC: Record<string, [string, string]> = { '/': ['index.html', 'text/html; charset=utf-8'], '/app.js': ['app.js', 'text/javascript'], '/style.css': ['style.css', 'text/css'] };

export function gateServer(e: Engine) {
  const sessions = new Map<string, { holder: string; until: number }>(), enrol = new Map<string, { challenge: string; until: number }>();
  const { s } = e, secure = e.origin.startsWith('https');
  const view = (r: any) => {
    const signers = s.all('SELECT g.kind, g.holder, h.name, g.at FROM signatures g JOIN holders h ON h.id=g.holder WHERE request=? ORDER BY g.id', r.id);
    let undoable = false; try { undoable = !r.undo_of && !r.undone_by && ['done', 'unknown'].includes(r.status) && !!e.rule(r).undo; } catch { /* the rule was removed */ }
    return { ...JSON.parse(r.subject), status: r.status, needed: r.needed, overCap: !!r.over_cap, requester: r.requester, batch: r.batch, created: r.created, runAt: r.run_at, finished: r.finished, error: r.error, undoneBy: r.undone_by, undoable, signers };
  };
  const page = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    res.setHeader('content-security-policy', `default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`);
    res.setHeader('x-content-type-options', 'nosniff'); res.setHeader('referrer-policy', 'no-referrer');
    try {
      const path = req.url!.split('?')[0], sid = /(?:^|; )ag=([\w-]+)/.exec(req.headers.cookie ?? '')?.[1];
      if (STATIC[path]) return void res.writeHead(200, { 'content-type': STATIC[path][1], 'cache-control': 'no-cache' }).end(pub(STATIC[path][0]));
      if (req.method === 'POST' && (req.headers.origin !== e.origin || !/^application\/json/.test(req.headers['content-type'] ?? ''))) throw new Refused('wrong origin');
      const ses = sid ? sessions.get(sha256(sid)) : undefined, me = ses && ses.until > Date.now() ? e.holder(ses.holder) : null;
      const body: any = req.method === 'POST' ? JSON.parse((await readBody(req, 512_000)).toString() || '{}') : {};
      const route = `${req.method} ${path}`;

      if (route === 'POST /api/sign/begin') {
        if (body.type !== 'login' && !me) throw new Refused('sign in first', 401);
        return json(res, 200, await e.begin(body.type, me && body.type !== 'login' ? me.id : null, (body.ids ?? []).map(String)));
      }
      if (route === 'POST /api/sign/finish') {
        const h = await e.finish(String(body.cid), body.response);
        if (me) return json(res, 200, { ok: true });
        const n = id(32); sessions.set(sha256(n), { holder: h.id, until: Date.now() + 8 * 3600_000 });
        return json(res, 200, { ok: true }, { 'set-cookie': `ag=${n}; HttpOnly; SameSite=Lax; Path=/; Max-Age=28800${secure ? '; Secure' : ''}` });
      }
      if (route === 'POST /api/enrol/begin' || route === 'POST /api/enrol/finish') {
        const hash = sha256(String(body.token)), inv = s.get('SELECT * FROM invites WHERE hash=? AND expires>?', hash, Date.now());
        if (!inv) throw new Refused('this invitation has expired or was used', 404);
        const h = e.holder(inv.holder)!;
        if (path.endsWith('begin')) {
          const o = await generateRegistrationOptions({ rpName: 'ActionGate', rpID: e.rpID, userName: h.name, userID: new Uint8Array(Buffer.from(h.id)), attestationType: 'none', authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
            excludeCredentials: s.all('SELECT id FROM keys').map(k => ({ id: k.id })) });
          enrol.set(hash, { challenge: o.challenge, until: Date.now() + 120_000 }); return json(res, 200, { options: o, holder: h });
        }
        const c = enrol.get(hash); enrol.delete(hash); if (!c || c.until < Date.now()) throw new Refused('try again', 401);
        const v = await verifyRegistrationResponse({ response: body.response, expectedChallenge: c.challenge, expectedOrigin: e.origin, expectedRPID: e.rpID, requireUserVerification: true }).catch(x => { throw new Refused(`key refused: ${x.message}`, 401); });
        if (!v.verified) throw new Refused('key refused', 401);
        if (v.registrationInfo.credentialDeviceType === 'multiDevice' && !e.cfg.allowSyncedPasskeys) throw new Refused('This passkey can be copied to other devices. Use a hardware security key.', 400);
        const k = v.registrationInfo.credential, status = s.meta('sealed') || e.cfg.checkers ? 'pending' : 'active';
        if (e.cfg.checkers) await e.checker('POST', '/propose', { id: h.id, name: h.name, roles: h.roles, key: { id: k.id, pubkey: Buffer.from(k.publicKey).toString('base64') } });
        s.run('DELETE FROM invites WHERE hash=?', hash);
        s.run('INSERT INTO keys(id,holder,pubkey,counter,transports,status,created) VALUES(?,?,?,?,?,?,?)', k.id, h.id, Buffer.from(k.publicKey).toString('base64'), k.counter, JSON.stringify(k.transports ?? []), status, Date.now()); s.stampKey(k.id);
        s.audit('key-enrolled', { key: k.id, holder: h.id, roles: h.roles, status }, true);
        const engineers = s.all(`SELECT DISTINCT h.id, h.roles FROM keys k JOIN holders h ON h.id=k.holder WHERE k.status='active'`).filter(x => JSON.parse(x.roles).includes('engineer'));
        if (!s.meta('sealed') && engineers.length >= 2) { s.setMeta('sealed', true); s.audit('sealed', { by: 'second engineer enrolled' }, true); }
        return json(res, 200, { status, code: e.cfg.checkers ? codeOf({ id: h.id, name: h.name, roles: h.roles, key: { id: k.id, pubkey: Buffer.from(k.publicKey).toString('base64') } }) : undefined });
      }
      if (route === 'GET /api/me') return json(res, 200, { me, frozen: e.frozen(), sealed: !!s.meta('sealed') });
      if (!me) throw new Refused('sign in first', 401);
      if (route === 'POST /api/logout') { sessions.delete(sha256(sid!)); return json(res, 200, {}, { 'set-cookie': 'ag=; Path=/; Max-Age=0' }); }
      if (route === 'GET /api/state') {
        e.expire();
        const open = s.all(`SELECT * FROM requests WHERE status IN ('draft','pending','approved','running') ORDER BY created DESC LIMIT 500`), past = s.all(`SELECT * FROM requests WHERE status NOT IN ('draft','pending','approved','running','expired') ORDER BY finished DESC LIMIT 100`);
        return json(res, 200, { open: open.map(view), past: past.map(view), caps: e.cfg.caps, usage: e.cfg.facades.map(f => ({ facade: f.name, ...e.usage(f.name) })) });
      }
      const one = /^\/api\/requests\/([\w-]+)(\/undo)?$/.exec(path);
      if (one && req.method === 'GET' && !one[2]) return json(res, 200, view(e.request(one[1])));
      if (one && req.method === 'POST' && one[2]) return json(res, 200, { id: e.undo(one[1], me.id).id });
      if (route === 'GET /api/people') return json(res, 200, { proposals: e.cfg.checkers ? e.proposals().map(({ key, ...p }: any) => p) : null, holders: s.all('SELECT * FROM holders ORDER BY name').map(h => ({ ...h, roles: JSON.parse(h.roles), keys: s.all('SELECT id,status,confirms,created FROM keys WHERE holder=?', h.id).map(k => ({ ...k, confirms: JSON.parse(k.confirms) })) })) });
      if (route === 'GET /api/audit') return json(res, 200, { broken: s.verifyAudit(), entries: s.all('SELECT seq,at,type,alert,data FROM audit ORDER BY seq DESC LIMIT 200').map(a => ({ ...a, data: JSON.parse(a.data) })) });
      throw new Refused('not found', 404);
    } catch (x) { fail(res, x); }
  };
  const t = e.cfg.tls; return t ? https.createServer({ cert: readFileSync(t.cert), key: readFileSync(t.key) }, page) : http.createServer(page);
}

/** Sends each audit entry to monitoring outside the gate, in order, and keeps trying. */
export function forwarder(e: Engine) {
  let busy = false;
  return async () => {
    if (!e.cfg.auditWebhook || busy) return; busy = true;
    try {
      for (const r of e.s.all('SELECT * FROM audit WHERE delivered=0 ORDER BY seq LIMIT 100')) {
        const x = await fetch(e.cfg.auditWebhook, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ ...r, alert: !!r.alert, data: JSON.parse(r.data), delivered: undefined }), signal: AbortSignal.timeout(5000) });
        if (!x.ok) break; e.s.run('UPDATE audit SET delivered=1 WHERE seq=?', r.seq);
      }
    } catch { /* next tick tries again */ } finally { busy = false; }
  };
}
