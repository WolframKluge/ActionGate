// The gate itself: requests, signatures, cap, hold, execution, undo, freeze.
import { generateAuthenticationOptions } from '@simplewebauthn/server';
import { createPrivateKey, randomUUID, sign as signWith } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { Config, Facade } from './config.ts';
import { describe, Refused, sha256, undoCall, undoRule, verifySignature } from './action.ts';
import type { Outcome, Payload, Role, SignType } from './action.ts';
import { call as send } from './net.ts';
import { canonical, classify, fillPath, trim } from './rules.ts';
import type { GateRule, Match } from './rules.ts';
import { id, Store } from './store.ts';

export { Refused };
export type { Role };
type Secret = { headers: Record<string, string>; body: string | null; snapshot: Record<string, unknown> };
const HOUR = 3600_000, DRAFT_TTL = 15 * 60_000, MAX_DRAFTS = 500, CHALLENGE_TTL = 120_000;

/** Duties that one person may not combine. Rule editors and watchers take no part in the actions. */
export function rolesConflict(roles: Role[]): boolean {
  return new Set(roles.map(r => r === 'approver' ? 'requester' : r)).size > 1;
}

const field = (o: any, path: string) => path.split('.').reduce((a: any, k) => a?.[k], o);
const allowedToAsk = (c: Facade['caller'], answer: unknown) => !c.require || [field(answer, c.require.field) ?? []].flat().some(x => c.require!.any.includes(String(x)));

export class Engine {
  cfg: Config & { hash: string }; s: Store; rpID: string; origin: string;
  #challenges = new Map<string, { payload: Payload; text: string }>();
  #tokens = new Map<string, { value: string; until: number }>();
  #busy = false;
  /** The signed action that is being sent right now. The admission webhook lets this one pass. */
  current: { facade: string; method: string; path: string } | null = null;
  constructor(cfg: Config & { hash: string }, s: Store) {
    this.cfg = cfg; this.s = s;
    this.rpID = new URL(cfg.publicUrl).hostname; this.origin = new URL(cfg.publicUrl).origin;
    if (s.meta('config') !== cfg.hash) { s.audit('rules-changed', { from: s.meta('config'), to: cfg.hash }, s.meta('config') !== null); s.setMeta('config', cfg.hash); }
    for (const r of s.all(`SELECT id FROM requests WHERE status='running'`)) {
      s.run(`UPDATE requests SET status='unknown', error='The gate stopped while this ran. Check the system by hand.', finished=? WHERE id=?`, Date.now(), r.id);
      s.audit('outcome-unknown', { request: r.id }, true);
    }
  }
  facade(name: string): Facade { const f = this.cfg.facades.find(f => f.name === name); if (!f) throw new Refused(`no facade ${name}`, 404); return f; }

  // ---- Upstream, with the gate's own credential --------------------------------------------
  async #auth(f: Facade, caller: Record<string, string>): Promise<Record<string, string>> {
    const c = f.credential;
    if (c.type === 'passthrough') return Object.fromEntries(['authorization', 'cookie'].flatMap(h => caller[h] ? [[h, caller[h]]] : []));
    if (c.type === 'header') return { [c.name]: process.env[c.env]! };
    if (c.type === 'bao') throw new Refused('only a checker takes logins from OpenBao', 500);
    if (c.type === 'bearer-file') return { authorization: `Bearer ${readFileSync(c.path, 'utf8').trim()}` };
    const t = this.#tokens.get(f.name);
    if (t && t.until > Date.now()) return { authorization: `Bearer ${t.value}` };
    const r = await fetch(c.tokenUrl, { method: 'POST', signal: AbortSignal.timeout(10_000), body: new URLSearchParams({ grant_type: 'client_credentials', ...this.#client(c) }) });
    if (!r.ok) throw new Refused(`the gate could not sign in to ${f.name}`, 502);
    const j = await r.json() as any;
    this.#tokens.set(f.name, { value: j.access_token, until: Date.now() + Math.max(0, (j.expires_in ?? 60) - 15) * 1000 });
    return { authorization: `Bearer ${j.access_token}` };
  }
  /** How the gate proves who it is to the sign-in service (RFC 7523 with a key). */
  #client(c: Extract<Facade['credential'], { type: 'oauth' }>): Record<string, string> {
    if (!c.keyFile) return { client_id: c.clientId, client_secret: process.env[c.env!]! };
    const now = Math.floor(Date.now() / 1000), part = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url');
    const body = `${part({ alg: 'RS256', typ: 'JWT' })}.${part({ iss: c.clientId, sub: c.clientId, aud: c.audience ?? c.tokenUrl, jti: randomUUID(), iat: now, exp: now + 60 })}`;
    return { client_id: c.clientId, client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: `${body}.${signWith('sha256', Buffer.from(body), createPrivateKey(readFileSync(c.keyFile))).toString('base64url')}` };
  }
  /** Removals by one person that passed without approval, in the last minutes. */
  #removed = new Map<string, number[]>();
  removal(f: Facade, who: string) {
    const w = f.watch ?? { minutes: 10, alert: 10, hold: 25 }, key = `${f.name} ${who}`, now = Date.now();
    const list = [...(this.#removed.get(key) ?? []).filter(at => at > now - w.minutes * 60_000), now].slice(-w.hold - 1); this.#removed.set(key, list);
    if (list.length === w.alert) this.s.audit('many-removals', { facade: f.name, who, count: list.length, minutes: w.minutes }, true);
    return { hold: list.length > w.hold, count: list.length, minutes: w.minutes };
  }
  async running() { return this.current; }
  /** A call with the gate's own credential, for its own upkeep. */
  async own(f: Facade, method: string, path: string, body?: unknown, signal = AbortSignal.timeout(10_000)) {
    return fetch(f.upstream + path, { method, headers: { ...await this.#auth(f, {}), accept: 'application/json', 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal });
  }
  async #snapshot(f: Facade, rule: GateRule, params: Record<string, string>, caller: Record<string, string>) {
    const out: Record<string, unknown> = {};
    for (const [name, spec] of Object.entries(rule.snapshot ?? {})) {
      const r = await fetch(f.upstream + fillPath(typeof spec === 'string' ? spec : spec.path, params), { headers: { ...await this.#auth(f, caller), accept: 'application/json' }, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
      if (!r.ok) throw new Refused(`cannot read the current state (${name}: HTTP ${r.status}), so the action is refused`, r.status === 404 ? 404 : 502);
      out[name] = trim(await r.json(), spec);
    }
    return out;
  }

  /** Who sent the call, according to the system itself, and whether they may ask for critical actions. */
  async caller(f: Facade, headers: Record<string, string>, ip: string) {
    const c = f.caller, own = Object.fromEntries(['authorization', 'cookie'].flatMap(h => headers[h] ? [[h, headers[h]]] : []));
    const bearer = /^Bearer (\S+)$/i.exec(headers.authorization ?? '')?.[1];
    if ('introspect' in c) {
      const r = bearer ? await fetch(c.introspect, { method: 'POST', body: new URLSearchParams({ token: bearer, ...this.#client(f.credential as any) }), redirect: 'manual', signal: AbortSignal.timeout(10_000) }) : null;
      const j = r?.ok ? await r.json().catch(() => null) as any : null;
      if (j?.active !== true || !j[c.user]) throw new Refused(`sign in to ${f.name} first`, 401);
      return { who: `${j[c.user]} from ${ip}`, name: String(j[c.user]), may: allowedToAsk(c, j) };
    }
    const r = Object.keys(own).length ? await fetch(f.upstream + c.path, { method: c.method, headers: { ...own, accept: 'application/json', 'content-type': 'application/json' }, body: c.body === undefined ? undefined : JSON.stringify(c.body), redirect: 'manual', signal: AbortSignal.timeout(10_000) }) : null;
    const j = r?.ok ? await r.json().catch(() => null) as any : null, user = field(j, c.user);
    if (!user) throw new Refused(`sign in to ${f.name} first`, 401);
    return { who: `${user} from ${ip}`, name: String(user), may: allowedToAsk(c, j) };
  }

  /**
   * kubectl sends some objects in a binary form, and Kubernetes takes YAML too. Neither can be shown to approvers.
   * A dry run changes nothing, and answers with the object as JSON. That JSON is then what people sign and what is sent.
   */
  async readable(f: Facade, method: string, url: string, type: string, raw: Buffer): Promise<string> {
    if (method !== 'POST' && method !== 'PUT') throw new Refused('a critical change must be sent as JSON, so that approvers can read it', 415);
    const r = this.cfg.checkers ? await this.checker('POST', '/dry-run', { facade: f.name, method, url, type, raw: raw.toString('base64') }).then(x => ({ ok: x.status < 300, status: x.status as number, json: async () => x.json })) : await fetch(`${f.upstream}${url}${url.includes('?') ? '&' : '?'}dryRun=All`, { method, body: new Uint8Array(raw), headers: { ...await this.#auth(f, {}), 'content-type': type, accept: 'application/json' }, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
    const j = await r.json().catch(() => null) as any;
    if (!r.ok || !j?.kind) throw new Refused(j?.message ?? 'the cluster could not read this object', r.status >= 400 && r.status < 500 ? r.status : 502);
    for (const k of ['uid', 'creationTimestamp', 'managedFields', 'generation', 'selfLink', ...(method === 'POST' ? ['resourceVersion', 'generateName'] : [])]) delete j.metadata?.[k];
    return JSON.stringify(j);
  }

  // ---- Step 1: the facade stops a critical call ---------------------------------------------
  async inspect(f: Facade, method: string, url: string, headers: Record<string, string>, body: string | null): Promise<Match & { snapshot?: Record<string, unknown> }> {
    let json: unknown; try { json = body ? JSON.parse(body) : undefined; } catch { /* not JSON: body conditions do not match */ }
    let snapshot: Record<string, unknown> | undefined;
    const m = await classify(method, url.split('?')[0], json, f, async (r, p) => snapshot = await this.#snapshot(f, r, p, headers));
    // Read again for the rule that won, since it may keep other values than the one that was tried first.
    return m.kind === 'gate' ? { ...m, snapshot: await this.#snapshot(f, m.rule, m.params, headers) } : m;
  }
  hold(f: Facade, rule: GateRule, params: Record<string, string>, call: { method: string; url: string; headers: Record<string, string>; body: string | null }, snapshot: Record<string, unknown>, sentBy: string, undoOf: string | null = null) {
    if (this.frozen() && !(rule.containment && !undoOf)) { this.s.audit('refused-frozen', { facade: f.name, rule: rule.id, url: call.url }, true); throw new Refused('Critical actions are frozen. Two people have to lift the freeze.', 423); }
    this.expire();
    if (this.s.get(`SELECT count(*) n FROM requests WHERE status='draft'`).n >= MAX_DRAFTS) throw new Refused('too many unsigned requests are waiting', 429);
    const rid = id(), claim = id(24), d = describe(f, rule, params, { method: call.method, url: call.url, contentType: call.headers['content-type'] ?? null, body: call.body }, snapshot, { id: rid, sentBy, undoOf });
    const { subject, text, body } = d;
    const secret: Secret = { headers: Object.fromEntries(['authorization', 'cookie', 'content-type', 'accept'].flatMap(h => call.headers[h] ? [[h, call.headers[h]]] : [])), body, snapshot };
    if (f.credential.type !== 'passthrough') { delete secret.headers.authorization; delete secret.headers.cookie; }
    this.s.run('INSERT INTO requests(id,facade,rule,digest,subject,secret,status,created,claim,undo_of) VALUES(?,?,?,?,?,?,?,?,?,?)', rid, f.name, rule.id, sha256(text), text, this.s.seal(secret, rid), 'draft', Date.now(), sha256(claim), undoOf);
    this.s.audit('held', { request: rid, facade: f.name, rule: rule.id, title: subject.title });
    return { id: rid, claim, url: `${this.cfg.publicUrl}/#/r/${rid}`, label: rule.label };
  }
  rule(r: any): GateRule {
    const f = this.facade(r.facade), subject = JSON.parse(r.subject);
    const rule = r.rule === f.default.id ? { ...f.default, method: subject.method, path: subject.url } : f.gate.find(g => g.id === r.rule);
    if (!rule) throw new Refused(`rule ${r.rule} no longer exists`);
    return r.undo_of ? undoRule(rule) : rule;
  }

  // ---- Step 2: every decision is a fresh signature over exactly what was decided -------------
  holder(hid: string | null) { const h = hid && this.s.get('SELECT * FROM holders WHERE id=?', hid); return h ? { id: h.id as string, name: h.name as string, roles: JSON.parse(h.roles) as Role[] } : null; }
  #need(hid: string | null, ...roles: Role[]) { const h = this.holder(hid); if (!h || !h.roles.some(r => roles.includes(r))) throw new Refused(`this needs the role ${roles.join(' or ')}`); return h; }
  request(rid: string) { const r = this.s.get('SELECT * FROM requests WHERE id=?', rid); if (!r) throw new Refused('no such request', 404); return r; }

  #check(type: SignType, hid: string | null, ids: string[]) {
    if (type === 'login') return;
    if (type === 'freeze') { if (!this.holder(hid)) throw new Refused('unknown holder'); return; }
    if (type === 'unfreeze') {
      const z = this.frozen(); if (!z) throw new Refused('nothing is frozen', 409);
      if (ids.length && ids[0] !== z.id) throw new Refused('that freeze is over', 409);
      if (z.by === hid || z.lifts.includes(hid!)) throw new Refused('two other people have to lift the freeze'); return;
    }
    if (this.cfg.checkers && (type === 'confirm-key' || type === 'refuse-key')) {
      this.#need(hid, 'approver'); const p = ids.length === 1 && this.proposals().find(x => x.code === ids[0]); if (!p) throw new Refused('no such pending key', 404);
      if (type === 'confirm-key' && (p.id === hid || p.signed.includes(hid!))) throw new Refused('somebody else has to confirm this key'); return;
    }
    if (type === 'refuse-key') throw new Refused('not possible here', 400);
    if (type === 'confirm-key') {
      this.#need(hid, 'engineer');
      for (const k of ids) { const key = this.s.get(`SELECT * FROM keys WHERE id=? AND status='pending'`, k); if (!key) throw new Refused('no such pending key', 404); if (key.holder === hid || JSON.parse(key.confirms).includes(hid)) throw new Refused('somebody else has to confirm this key'); }
      return;
    }
    if (!ids.length || ids.length > 500 || new Set(ids).size !== ids.length) throw new Refused('between 1 and 500 different requests', 400);
    this.#need(hid, type === 'request' ? 'requester' : 'approver');
    if (type !== 'reject' && this.frozen() && !ids.every(x => this.#contains(this.request(x)))) throw new Refused('critical actions are frozen', 423);
    for (const x of ids) {
      const r = this.request(x);
      if (r.status !== (type === 'request' ? 'draft' : 'pending') && !(type === 'reject' && r.status === 'approved')) throw new Refused(`request ${x} is ${r.status}`, 409);
      if (type === 'approve' && r.requester === hid) throw new Refused('you cannot approve your own request');
      if (type === 'approve' && this.s.get('SELECT 1 FROM signatures WHERE request=? AND holder=?', x, hid)) throw new Refused('you have signed this already', 409);
      if (sha256(r.subject) !== r.digest) throw new Refused('stored request was changed');
    }
  }
  #contains(r: any) { return !r.undo_of && !!this.rule(r).containment; }
  async begin(type: SignType, hid: string | null, ids: string[]) {
    this.expire(); this.#check(type, hid, ids);
    const items = type === 'unfreeze' ? [{ id: this.frozen()!.id, digest: sha256(this.frozen()!.id) }] : type === 'freeze' || type === 'login' ? [] : ids.map(x => ({ id: x, digest: this.cfg.checkers && (type === 'confirm-key' || type === 'refuse-key') ? x : type === 'confirm-key' ? sha256(this.s.get('SELECT k.pubkey||h.id||h.name||h.roles v FROM keys k JOIN holders h ON h.id=k.holder WHERE k.id=?', x).v) : this.request(x).digest }));
    const payload: Payload = { type, holder: hid, items, nonce: id(16), issued: Date.now() };
    const text = canonical(payload), cid = id();
    if (this.#challenges.size > 5000) throw new Refused('busy', 429);
    this.#challenges.set(cid, { payload, text });
    setTimeout(() => this.#challenges.delete(cid), CHALLENGE_TTL).unref();
    const keys = hid ? this.s.all(`SELECT id, transports FROM keys WHERE holder=? AND status='active'`, hid) : [];
    const options = await generateAuthenticationOptions({ rpID: this.rpID, userVerification: 'required', timeout: CHALLENGE_TTL, challenge: new Uint8Array(Buffer.from(sha256(text), 'hex')), allowCredentials: keys.map(k => ({ id: k.id, transports: JSON.parse(k.transports ?? '[]') })) });
    return { cid, options };
  }
  async #verify(text: string, response: any, counter?: number) {
    const k = this.s.get(`SELECT * FROM keys WHERE id=? AND status='active'`, String(response?.id));
    if (!k) throw new Refused('unknown or inactive key', 401);
    if (!this.s.keyIsGenuine(k.id)) { this.s.audit('key-tampered', { key: k.id }, true); throw new Refused('this key was changed outside the gate', 401); }
    return { key: k, counter: await verifySignature({ payload: text, response }, { id: k.id, pubkey: k.pubkey, counter: counter ?? k.counter }, this.origin) };
  }
  async finish(cid: string, response: any) {
    const c = this.#challenges.get(cid); this.#challenges.delete(cid);
    if (!c) throw new Refused('this challenge has expired or was used', 401);
    const { payload: p, text } = c, { key, counter } = await this.#verify(text, response);
    if (p.holder && key.holder !== p.holder) throw new Refused('this key belongs to somebody else', 401);
    const ids = p.items.map(i => i.id), hid = key.holder as string;
    this.#check(p.type, hid, ids); // State may have changed while the person looked for the key.
    this.s.run('UPDATE keys SET counter=? WHERE id=?', counter, key.id);
    const sign = (rid: string, kind: string) => this.s.run('INSERT INTO signatures(request,kind,holder,key,payload,response,at) VALUES(?,?,?,?,?,?,?)', rid, kind, hid, key.id, text, JSON.stringify(response), Date.now());
    if (p.type === 'login') this.s.audit('signed-in', { holder: hid });
    if (p.type === 'request') this.#tx(() => {
      const batch = id(), used = new Map<string, number>();
      for (const r of ids.map(x => this.request(x))) {
        const rule = this.rule(r), n = rule.counted === false ? 0 : 1, planned = (used.get(r.facade) ?? 0) + n; used.set(r.facade, planned);
        sign(r.id, 'request'); this.s.run('UPDATE requests SET requester=?, batch=? WHERE id=?', hid, batch, r.id);
        this.#settle(this.request(r.id), n > 0 && this.#overCap(r.facade, planned));
        this.s.audit('requested', { request: r.id, holder: hid, batch, needed: this.request(r.id).needed });
      }
    });
    if (p.type === 'approve') this.#tx(() => { for (const x of ids) { sign(x, 'approve'); this.s.audit('approved', { request: x, holder: hid }); const r = this.request(x); this.#settle(r, !!r.over_cap); } });
    if (p.type === 'reject') this.#tx(() => { for (const x of ids) { this.s.run(`UPDATE requests SET status='rejected', finished=?, error=? WHERE id=?`, Date.now(), `Rejected by ${hid}`, x); this.s.audit('rejected', { request: x, holder: hid }); } });
    if (p.type === 'freeze' && !this.frozen()) {
      this.s.setMeta('freeze', { id: sha256(text), by: hid, at: Date.now(), lifts: [] }); this.s.audit('frozen', { holder: hid }, true);
      if (this.cfg.checkers) { this.s.setMeta('freeze-to-send', { payload: text, response }); await this.sync().catch(() => {}); }
    }
    if (p.type === 'unfreeze' && this.cfg.checkers) { await this.checker('POST', '/unfreeze', { payload: text, response }); await this.sync(); }
    else if (p.type === 'unfreeze') { const z = this.frozen()!; z.lifts.push(hid); const lifted = z.lifts.length >= 2; this.s.setMeta('freeze', lifted ? null : z); this.s.audit(lifted ? 'freeze-lifted' : 'freeze-lift-signed', { holder: hid }, true); }
    if (this.cfg.checkers && (p.type === 'confirm-key' || p.type === 'refuse-key')) { await this.checker('POST', `/${p.type}`, { payload: text, response }); await this.sync(); }
    else if (p.type === 'confirm-key') for (const x of ids) {
      const k = this.s.get('SELECT * FROM keys WHERE id=?', x), confirms = [...JSON.parse(k.confirms), hid];
      this.s.run('UPDATE keys SET confirms=?, status=? WHERE id=?', JSON.stringify(confirms), confirms.length >= 2 ? 'active' : 'pending', x); this.s.stampKey(x);
      this.s.audit(confirms.length >= 2 ? 'key-active' : 'key-confirmed', { key: x, holder: k.holder, by: hid }, true);
    }
    return this.holder(hid)!;
  }
  #tx(f: () => void) { this.s.db.exec('BEGIN IMMEDIATE'); try { f(); this.s.db.exec('COMMIT'); } catch (e) { this.s.db.exec('ROLLBACK'); throw e; } }

  // ---- Step 3: cap and hold -----------------------------------------------------------------
  usage(facade: string) { const n = (ms: number) => this.s.get('SELECT count(*) n FROM usage WHERE facade=? AND at>?', facade, Date.now() - ms).n as number; return { hour: n(HOUR), day: n(24 * HOUR) }; }
  #overCap(facade: string, extra: number) { const u = this.usage(facade); return u.hour + extra > this.cfg.caps.hour || u.day + extra > this.cfg.caps.day; }
  #settle(r: any, over: boolean) {
    const rule = this.rule(r), needed = over ? rule.overCapApprovals : rule.approvals;
    const got = this.s.get(`SELECT count(*) n FROM signatures WHERE request=? AND kind='approve'`, r.id).n;
    const ready = got >= needed, hold = this.cfg.checkers ? 0 : rule.holdSeconds ?? 0; // Checkers keep the hold themselves.
    this.s.run('UPDATE requests SET needed=?, over_cap=?, status=?, run_at=? WHERE id=?', needed, over ? 1 : 0, ready ? 'approved' : 'pending', ready ? Date.now() + hold * 1000 : null, r.id);
    if (ready && hold) this.s.audit('hold-started', { request: r.id, until: Date.now() + hold * 1000 }, true);
  }
  expire() {
    const end = (sql: string, before: number) => { for (const r of this.s.all(sql, before)) { this.s.run(`UPDATE requests SET status='expired', finished=? WHERE id=?`, Date.now(), r.id); this.s.audit('expired', { request: r.id }); } };
    end(`SELECT id FROM requests WHERE status='draft' AND created<?`, Date.now() - DRAFT_TTL);
    end(`SELECT id FROM requests WHERE status='pending' AND created<?`, Date.now() - this.cfg.approvalTtlSeconds * 1000);
  }

  // ---- Step 4: run, one at a time -----------------------------------------------------------
  /** Runs everything that is due. Calls never overlap, so the cap cannot be raced. */
  async tick() {
    if (this.#busy) return; this.#busy = true;
    try {
      this.expire();
      for (;;) {
        const due = this.s.all(`SELECT * FROM requests WHERE status='approved' AND run_at<=? ORDER BY run_at, rowid LIMIT 500`, Date.now());
        const r = this.frozen() ? due.find(x => { try { return this.#contains(x); } catch { return false; } }) : due[0];
        if (!r) return;
        await this.#execute(r);
      }
    } finally { this.#busy = false; }
  }
  async #execute(r: any) {
    const fail = (status: string, error: string, alert = true) => {
      this.s.run('UPDATE requests SET status=?, error=?, finished=? WHERE id=?', status, error, Date.now(), r.id);
      this.s.audit(status === 'unknown' ? 'outcome-unknown' : 'stopped', { request: r.id, error }, alert);
      // A batch stops at its first failure, before the same mistake reaches the rest.
      for (const o of this.s.all(`SELECT id FROM requests WHERE batch=? AND status IN ('approved','pending')`, r.batch)) {
        this.s.run(`UPDATE requests SET status='stopped', error=?, finished=? WHERE id=?`, `Stopped because ${r.id} in the same batch failed`, Date.now(), o.id);
        this.s.audit('stopped', { request: o.id, because: r.id });
      }
    };
    if (this.cfg.checkers) return this.#hand(r, fail);
    let sent = false;
    try {
      const f = this.facade(r.facade), rule = this.rule(r), subject = JSON.parse(r.subject), counted = rule.counted !== false;
      if (counted && !r.over_cap && this.#overCap(r.facade, 1)) {
        this.s.audit('cap-reached', { facade: r.facade, request: r.id, usage: this.usage(r.facade) }, true);
        this.#settle(r, true); if (this.request(r.id).status === 'pending') return;
      }
      await this.#evidence(this.request(r.id), rule);
      const secret = this.s.open(r.secret, r.id) as Secret;
      if (sha256(secret.body ?? '') !== subject.bodyHash || sha256(canonical(secret.snapshot)) !== subject.snapshotHash) throw new Refused('stored body was changed');
      if (!r.undo_of) { const now = await this.#snapshot(f, rule, subject.params, secret.headers); if (sha256(canonical(now)) !== subject.snapshotHash) throw new Refused('the target changed after the request was signed'); }
      const auth = await this.#auth(f, secret.headers);
      if (this.frozen() && !this.#contains(r)) return; // Last look before anything leaves.
      this.s.run(`UPDATE requests SET status='running' WHERE id=?`, r.id);
      if (counted) this.s.run('INSERT INTO usage VALUES(?,?,?)', r.facade, Date.now(), r.id);
      this.s.audit('running', { request: r.id });
      sent = true;
      this.current = { facade: f.name, method: subject.method, path: subject.url.split('?')[0] };
      const { ['content-type']: ct, accept } = secret.headers;
      const res = await fetch(f.upstream + subject.url, { method: subject.method, body: secret.body ?? undefined, redirect: 'manual', signal: AbortSignal.timeout(60_000), headers: { ...(ct && { 'content-type': ct }), ...(accept && { accept }), ...auth } });
      const buf = Buffer.from(await res.arrayBuffer());
      const headers = Object.fromEntries(['content-type', 'location'].flatMap(h => res.headers.get(h) ? [[h, res.headers.get(h)!]] : []));
      this.s.run('UPDATE requests SET response=? WHERE id=?', this.s.seal({ status: res.status, headers, body: buf.toString('base64') }, r.id), r.id);
      // A redirect can mean "done" or "please sign in". Never report it as done.
      if (res.status >= 500 || (res.status >= 300 && res.status < 400)) return fail('unknown', `${r.facade} answered HTTP ${res.status}. Check the system by hand.`);
      if (res.status >= 400) return fail('failed', `${r.facade} answered HTTP ${res.status}`);
      this.s.run(`UPDATE requests SET status='done', finished=? WHERE id=?`, Date.now(), r.id);
      if (r.undo_of) this.s.run('UPDATE requests SET undone_by=? WHERE id=?', r.id, r.undo_of);
      this.s.audit('done', { request: r.id, http: res.status, undoOf: r.undo_of ?? undefined });
    } catch (e: any) {
      if (sent) fail('unknown', `No clear answer (${e.message}). Check the system by hand.`); else fail('stopped', e.message);
    } finally { this.current = null; }
  }
  // ---- With separate checkers -----------------------------------------------------------------
  /** Asks the checkers in turn. Asking twice is safe: they run each action once and then repeat the answer. */
  async checker(method: string, path: string, body?: unknown, timeout = 20_000): Promise<any> {
    const c = this.cfg.checkers!; let why: any = new Refused('no checker can be reached', 503);
    for (const url of c.urls) {
      try { const r = await send(url + path, { method, body, tls: c.tls, timeout }); if (r.status === 200) return r.json; const e = new Refused(r.json?.error ?? `checker: HTTP ${r.status}`, r.status); if (r.status !== 503 && r.status !== 500) throw e; why = e; }
      catch (e: any) { if (e instanceof Refused) throw e; }
    }
    throw why;
  }
  async #hand(r: any, fail: (status: string, error: string) => void) {
    const secret = this.s.open(r.secret, r.id) as Secret, later = (ms: number) => this.s.run('UPDATE requests SET run_at=? WHERE id=?', Date.now() + ms, r.id);
    const evidence = this.s.all('SELECT payload, response FROM signatures WHERE request=? ORDER BY id', r.id).map(g => ({ payload: g.payload, response: JSON.parse(g.response) }));
    let o: Outcome;
    try { o = await this.checker('POST', '/run', { subject: r.subject, body: secret.body, accept: secret.headers.accept, evidence }, 45_000); }
    catch (e: any) { if (e.status === 503) { this.s.run('UPDATE requests SET error=? WHERE id=?', 'Waiting for the checkers. Nothing has been lost.', r.id); later(2000); return; } return fail('stopped', e.message); }
    if (o.status === 'running') return void later(1000);
    if (o.status === 'frozen') { later(3000); return void await this.sync().catch(() => {}); }
    if (o.status === 'holding') return void this.s.run('UPDATE requests SET run_at=?, error=NULL WHERE id=?', o.until!, r.id);
    if (o.status === 'needs-approval') { this.s.audit('cap-reached', { request: r.id }, true); return void this.s.run(`UPDATE requests SET status='pending', over_cap=1, needed=?, run_at=NULL WHERE id=?`, this.rule(r).overCapApprovals, r.id); }
    if (o.response) this.s.run('UPDATE requests SET response=? WHERE id=?', this.s.seal(o.response, r.id), r.id);
    if (o.status !== 'done') return fail(o.status, o.error ?? o.status);
    this.s.run(`UPDATE requests SET status='done', error=NULL, finished=? WHERE id=?`, Date.now(), r.id);
    if (this.rule(r).counted !== false) this.s.run('INSERT INTO usage VALUES(?,?,?)', r.facade, Date.now(), r.id);
    if (r.undo_of) this.s.run('UPDATE requests SET undone_by=? WHERE id=?', r.id, r.undo_of);
    this.s.audit('done', { request: r.id, http: o.http, undoOf: r.undo_of ?? undefined });
  }
  /** Keys that wait for signatures, as the checkers see them. */
  proposals(): { code: string; id: string; name: string; roles: Role[]; signed: string[] }[] { return this.s.meta('proposals') ?? []; }
  /** Takes the freeze and the approvers from the checkers. Every front then knows the same people. */
  async sync() {
    if (!this.cfg.checkers) return;
    const f = this.s.meta('freeze-to-send');
    if (f) { try { await this.checker('POST', '/freeze', f); } catch (e: any) { if (e.status === 503) throw e; this.s.audit('freeze-refused', { error: e.message }, true); } this.s.setMeta('freeze-to-send', null); }
    const x = await this.checker('GET', '/status', undefined, 6000), before = this.s.meta('freeze');
    this.s.setMeta('proposals', x.proposals);
    this.s.setMeta('freeze', x.freeze); if (!!before !== !!x.freeze) this.s.audit(x.freeze ? 'frozen' : 'freeze-lifted', { from: 'checker' }, true);
    const keys = new Set<string>();
    this.#tx(() => {
      for (const a of x.approvers) {
        this.s.run('INSERT INTO holders VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name, roles=excluded.roles', a.id, a.name, JSON.stringify(a.roles));
        for (const k of a.keys) { keys.add(k.id); this.s.run(`INSERT INTO keys(id,holder,pubkey,counter,transports,status,created) VALUES(?,?,?,0,'[]','active',?) ON CONFLICT(id) DO UPDATE SET holder=excluded.holder, pubkey=excluded.pubkey, status='active'`, k.id, a.id, k.pubkey, Date.now()); this.s.stampKey(k.id); }
      }
      for (const k of this.s.all(`SELECT id FROM keys WHERE status='active'`)) if (!keys.has(k.id)) { this.s.run(`UPDATE keys SET status='revoked' WHERE id=?`, k.id); this.s.stampKey(k.id); }
    });
  }
  /** Checks every signature again from the start, so a row edited in the database runs nothing. */
  async #evidence(r: any, rule: GateRule) {
    if (sha256(r.subject) !== r.digest || JSON.parse(r.subject).id !== r.id) throw new Refused('stored request was changed');
    const signers = { request: new Set<string>(), approve: new Set<string>() };
    for (const g of this.s.all('SELECT * FROM signatures WHERE request=?', r.id)) {
      const p = JSON.parse(g.payload) as Payload, { key } = await this.#verify(g.payload, JSON.parse(g.response), 0);
      if (p.type !== g.kind || !p.items.some(i => i.id === r.id && i.digest === r.digest)) throw new Refused('a signature covers something else');
      this.#need(key.holder, p.type === 'request' ? 'requester' : 'approver');
      signers[p.type as 'request' | 'approve'].add(key.holder);
    }
    const [requester] = signers.request; signers.approve.delete(requester);
    const needed = r.over_cap || (rule.counted !== false && this.#overCap(r.facade, 1)) ? rule.overCapApprovals : rule.approvals;
    if (signers.request.size !== 1 || signers.approve.size < needed) throw new Refused('the signatures are not enough');
  }

  // ---- Step 5: undo and freeze --------------------------------------------------------------
  undo(rid: string, hid: string) {
    this.#need(hid, 'requester');
    const r = this.request(rid), f = this.facade(r.facade);
    if (r.undo_of || r.undone_by || !['done', 'unknown'].includes(r.status)) throw new Refused('this cannot be undone', 409);
    const rule = this.rule(r); if (!rule.undo) throw new Refused('this action has no undo', 409);
    const subject = JSON.parse(r.subject), secret = this.s.open(r.secret, r.id) as Secret;
    const c = undoCall(rule, subject, secret.body, secret.snapshot);
    return this.hold(f, undoRule(rule, subject.title), subject.params, { method: c.method, url: c.url, headers: { ...secret.headers, 'content-type': 'application/json', accept: 'application/json' }, body: c.body }, {}, `${this.holder(hid)!.name}, in ActionGate`, rid);
  }
  frozen(): { id: string; by: string; at: number; lifts: string[] } | null { return this.s.meta('freeze'); }

  /** The caller's browser or script collects the real answer with the claim it was given. */
  outcome(rid: string, claim: string) {
    const r = this.s.get('SELECT * FROM requests WHERE id=? AND claim=?', rid, sha256(claim)); if (!r) throw new Refused('no such request', 404);
    const got = this.s.get(`SELECT count(*) n FROM signatures WHERE request=? AND kind='approve'`, rid).n;
    return { status: r.status, needed: r.needed, got, runAt: r.run_at, error: r.error, response: r.response && r.finished ? this.s.open(r.response, rid) : null };
  }
}
