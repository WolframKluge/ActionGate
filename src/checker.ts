// The checker. It trusts nobody: not the front, not its database, not its own neighbours.
// It knows its own rules and approvers, checks each signature, claims the action in OpenBao so that it runs once, and runs it.
import type { Config, Facade } from './config.ts';
import { randomBytes } from 'node:crypto';
import { codeOf, describe, Refused, sha256, undoCall, undoRule, verifySignature } from './action.ts';
import type { Evidence, Outcome, Payload, Proposal, Role } from './action.ts';
import { Bao, Conflict } from './bao.ts';
import type { Running } from './kubernetes.ts';
import { canonical, classify, fillPath, removes, tally, trim } from './rules.ts';
import type { GateRule } from './rules.ts';

type Freeze = { id: string; by: string; at: number; lifts: string[] };
type State = { freeze: Freeze | null; frozenBefore: string[]; usage: Record<string, { at: number; id: string }[]>; running: (Running & { id: string; node: string; at: number }) | null };
type Run = { status: 'running' | 'done' | 'failed' | 'unknown'; subject?: string; body?: string | null; snapshot?: Record<string, unknown>; node: string; at: number; finished?: number; error?: string; http?: number; response?: Outcome['response']; undoneBy?: string };
export type Approver = { id: string; name: string; roles: Role[]; keys: { id: string; pubkey: string }[] };
type Pending = { p: Proposal; at: number; state: 'open' | 'done' | 'rejected'; evidence: Evidence[] };
type Admissions = { records: { p: Proposal; evidence: Evidence[] }[]; revoked: { key: string; after: number }[] };
export type Bundle = { subject: string; body: string | null; accept?: string; evidence: Evidence[] };

const PROPOSAL_LIFE = 24 * 3600_000, MAX_OPEN = 100;
const HOUR = 3600_000, SEND_TIMEOUT = 30_000, START_WITHIN = 10_000;
/** A lock this old belongs to a checker that died. It is longer than a live one can take. */
export const LOCK_STALE = 60_000;
const EMPTY: State = { freeze: null, frozenBefore: [], usage: {}, running: null };
function add(list: Approver[], p: Proposal) {
  let a = list.find(x => x.id === p.id);
  if (!a) list.push(a = { id: p.id, name: p.name, roles: p.roles, keys: [] });
  if (!a.keys.some(k => k.id === p.key.id)) a.keys.push(p.key);
}

export class Checker {
  cfg: Config; bao: Bao; node: string; origin: string; stale: number;
  #logins = new Map<string, { value: string; until: number }>();
  #founders = new Map<string, Proposal>(); #cache: { of: string; list: Approver[] } | null = null;
  #run = randomBytes(8).toString('hex'); #seq = 0; #last = ''; #unsent: string[] = []; #sending: Promise<void> | null = null;
  constructor(cfg: Config, node: string, stale = LOCK_STALE) { this.cfg = cfg; this.bao = new Bao(cfg.bao!); this.node = node; this.origin = new URL(cfg.publicUrl).origin; this.stale = stale; }

  /** The record: one JSON line each, chained so that a removed or changed line shows. A copy goes to a collector outside this server. */
  audit(type: string, data: object, alert = false) {
    const body = { ...data, at: new Date().toISOString(), node: this.node, type, alert, run: this.#run, seq: ++this.#seq, prev: this.#last };
    this.#last = sha256(canonical(JSON.parse(JSON.stringify(body))));
    const line = JSON.stringify({ ...body, hash: this.#last }); console.log(line);
    if (this.cfg.auditWebhook) { this.#unsent.push(line); if (this.#unsent.length > 10_000) this.#unsent.shift(); void this.flush(); }
  }
  flush(): Promise<void> {
    if (!this.cfg.auditWebhook || !this.#unsent.length) return this.#sending ?? Promise.resolve();
    return this.#sending ??= (async () => {
      try {
        while (this.#unsent.length) {
          const r = await fetch(this.cfg.auditWebhook!, { method: 'POST', headers: { 'content-type': 'application/json' }, body: this.#unsent[0], signal: AbortSignal.timeout(5000) });
          if (!r.ok) break; this.#unsent.shift();
        }
      } catch { /* tried again with the next line, or by the timer */ } finally { this.#sending = null; }
    })();
  }
  /** All checkers must work by the same rules. Somebody who weakens one server shows up here. */
  async compare() {
    const mine = sha256(canonical({ facades: this.cfg.facades.map(f => ({ name: f.name, deny: f.deny ?? [], allow: f.allow, gate: f.gate, default: f.default, webhook: f.webhook?.mode ?? null })), caps: this.cfg.caps, founders: [...this.cfg.checkerNode!.founders ?? []].sort() }));
    for (let i = 0; i < 5; i++) {
      const s = await this.bao.get<{ nodes: Record<string, string> }>('config'), nodes = s?.data.nodes ?? {};
      const others = Object.entries(nodes).filter(([n, h]) => n !== this.node && h !== mine).map(([n]) => n);
      if (others.length) this.audit('rules-differ', { from: others }, true);
      if (nodes[this.node] === mine) return;
      try { await this.bao.put('config', { nodes: { ...nodes, [this.node]: mine } }, s?.version ?? 0); return; } catch (e) { if (!(e instanceof Conflict)) throw e; }
    }
  }

  // ---- Shared state ---------------------------------------------------------------------------
  async state(patience?: number) { const s = await this.bao.get<State>('state', patience); return { data: s?.data ?? structuredClone(EMPTY), version: s?.version ?? 0 }; }
  /** Changes the state as one step. If another checker was faster, looks again at what is there now. */
  async #change<T>(f: (s: State) => T): Promise<T> {
    for (let i = 0; i < 20; i++) {
      const { data, version } = await this.state(), out = f(data);
      try { await this.bao.put('state', data, version); return out; } catch (e) { if (!(e instanceof Conflict)) throw e; await new Promise(r => setTimeout(r, Math.random() * 60 * (i + 1))); }
    }
    throw new Refused('too busy, try again', 503);
  }

  /** One count for each person, kept where all checkers see it. */
  async removal(facade: string, who: string) {
    const f = this.facade(facade), key = `removals/${sha256(`${f.name} ${who}`)}`;
    for (let i = 0; i < 20; i++) {
      const s = await this.bao.get<{ at: number[] }>(key), n = tally(s?.data.at ?? [], f.watch);
      try { await this.bao.put(key, { at: n.list }, s?.version ?? 0); } catch (e) { if (!(e instanceof Conflict)) throw e; await new Promise(r => setTimeout(r, Math.random() * 60 * (i + 1))); continue; }
      if (n.alert) this.audit('many-removals', { facade, who, count: n.count, minutes: n.minutes }, true);
      return { hold: n.hold, count: n.count, minutes: n.minutes };
    }
    throw new Refused('too busy, try again', 503);
  }

  // ---- Who may sign ---------------------------------------------------------------------------
  // Nothing in OpenBao is believed just because it is there. The first people are named in this server's own settings.
  // Everybody else is there because two of those already in signed for them, and every checker checks that itself.
  async approvers(): Promise<Approver[]> {
    for (const code of this.cfg.checkerNode!.founders ?? []) if (!this.#founders.has(code)) {
      const p = (await this.bao.get<Pending>(`proposals/${code}`))?.data.p; if (p && codeOf(p) === code) this.#founders.set(code, p);
    }
    const doc = (await this.bao.get<Admissions>('approvers'))?.data ?? { records: [], revoked: [] }, of = canonical([[...this.#founders.keys()], doc]);
    if (this.#cache?.of === of) return this.#cache.list;
    const list: Approver[] = [];
    for (const p of this.#founders.values()) add(list, p);
    for (const [n, rec] of doc.records.entries()) {
      const gone = new Set(doc.revoked.filter(x => x.after <= n).map(x => x.key)), signers = new Set<string>();
      for (const e of rec.evidence) { const who = await this.#vouches(e, rec.p, list.map(a => ({ ...a, keys: a.keys.filter(k => !gone.has(k.id)) }))); if (who) signers.add(who); }
      if (signers.size >= 2) add(list, rec.p);
    }
    const revoked = new Set(doc.revoked.map(x => x.key)), now = list.map(a => ({ ...a, keys: a.keys.filter(k => !revoked.has(k.id)) })).filter(a => a.keys.length);
    this.#cache = { of, list: now }; return now;
  }
  async #vouches(e: Evidence, p: Proposal, list: Approver[]): Promise<string | null> {
    try {
      const { who, p: signed } = await this.#signer(e, list), code = codeOf(p);
      return signed.type === 'confirm-key' && signed.holder === who.id && who.id !== p.id && who.roles.includes('approver') && signed.items.some(i => i.id === code && i.digest === code) ? who.id : null;
    } catch { return null; }
  }

  // ---- Logins and reads -----------------------------------------------------------------------
  facade(name: string): Facade { const f = this.cfg.facades.find(f => f.name === name); if (!f) throw new Refused(`no facade ${name}`, 404); return f; }
  async login(f: Facade): Promise<Record<string, string>> {
    const c = f.credential; if (c.type !== 'bao') throw new Refused('the checker takes logins from OpenBao only', 500);
    const have = this.#logins.get(f.name); if (have && have.until > Date.now()) return { [c.header ?? 'authorization']: have.value };
    const r = await this.bao.request(c.body ? 'POST' : 'GET', c.path, c.body), v = c.field.split('.').reduce((a: any, k) => a?.[k], r.json?.data);
    if (r.status !== 200 || !v) throw new Refused(`no login for ${f.name} from OpenBao (HTTP ${r.status} ${JSON.stringify(r.json?.errors ?? '')})`, 502);
    const value = `${c.prefix ?? 'Bearer '}${v}`; this.#logins.set(f.name, { value, until: Date.now() + Math.min(5 * 60_000, (r.json.lease_duration || 300) * 500) });
    return { [c.header ?? 'authorization']: value };
  }
  async own(f: Facade, method: string, path: string, body?: unknown, signal = AbortSignal.timeout(10_000)) {
    return fetch(f.upstream + path, { method, headers: { ...await this.login(f), accept: 'application/json', 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal });
  }
  async #look(f: Facade, rule: GateRule, params: Record<string, string>) {
    const out: Record<string, unknown> = {};
    for (const [name, spec] of Object.entries(rule.snapshot ?? {})) { const r = await this.own(f, 'GET', fillPath(typeof spec === 'string' ? spec : spec.path, params)); if (!r.ok) throw new Refused(`cannot read the current state (${name}: HTTP ${r.status})`, r.status === 404 ? 404 : 502); out[name] = trim(await r.json(), spec); }
    return out;
  }
  /** Turns YAML or a binary object into JSON. dryRun=All is fixed here, so this changes nothing. */
  async dryRun(facade: string, method: string, url: string, type: string, raw: Buffer): Promise<{ status: number; json: any }> {
    const f = this.facade(facade); if (f.kind !== 'kubernetes' || !['POST', 'PUT'].includes(method) || /dryRun/i.test(url)) throw new Refused('not possible', 400);
    const m = await classify(method, url.split('?')[0], undefined, { ...f, gate: f.gate.filter(g => !g.onlyChanges) }, async () => ({})); if (m.kind !== 'gate') throw new Refused('not a critical action', 400);
    const r = await fetch(`${f.upstream}${url}${url.includes('?') ? '&' : '?'}dryRun=All`, { method, body: new Uint8Array(raw), headers: { ...await this.login(f), 'content-type': type, accept: 'application/json' }, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
    return { status: r.status, json: await r.json().catch(() => null) };
  }

  // ---- Signatures -----------------------------------------------------------------------------
  async #signer(e: Evidence, list: Approver[]) {
    const who = list.find(a => a.keys.some(k => k.id === e.response?.id)); if (!who) throw new Refused('signed with a key that this checker does not know');
    await verifySignature(e, { ...who.keys.find(k => k.id === e.response.id)!, counter: 0 }, this.origin);
    const p = JSON.parse(e.payload) as Payload; if (p.holder && p.holder !== who.id) throw new Refused('this key belongs to somebody else');
    return { who, p };
  }
  async #signatures(id: string, digest: string, evidence: Evidence[]) {
    if (!Array.isArray(evidence) || evidence.length > 20) throw new Refused('no signatures', 400);
    const list = await this.approvers(), by = { request: new Set<string>(), approve: new Set<string>() };
    for (const e of evidence) {
      const { who, p } = await this.#signer(e, list);
      if ((p.type !== 'request' && p.type !== 'approve') || !p.items.some(i => i.id === id && i.digest === digest)) throw new Refused('a signature covers something else');
      if (!who.roles.includes(p.type === 'request' ? 'requester' : 'approver')) throw new Refused(`${who.name} may not ${p.type}`);
      by[p.type].add(who.id);
    }
    const [requester] = by.request; by.approve.delete(requester);
    if (by.request.size !== 1) throw new Refused('exactly one person has to request');
    return { requester, approvals: by.approve.size };
  }

  // ---- Run ------------------------------------------------------------------------------------
  async run(b: Bundle): Promise<Outcome> {
    const told = JSON.parse(b.subject), id = String(told.id);
    if (!/^[\w-]{8,40}$/.test(id) || canonical(told) !== b.subject) throw new Refused('malformed request', 400);
    const before = await this.bao.get<Run>(`runs/${id}`); if (before) return this.#told(before.data, b.subject);
    const f = this.facade(told.facade), call = { method: told.method, url: told.url, contentType: told.contentType, body: b.body };

    // Work out the rule and the description ourselves. The front's opinion does not count.
    let rule: GateRule, params: Record<string, string>, snapshot: Record<string, unknown> = {}, original: { data: Run; version: number } | null = null;
    if (told.undoOf) {
      original = await this.bao.get<Run>(`runs/${told.undoOf}`); const o = original?.data;
      if (!o?.subject || o.undoneBy || !['done', 'unknown'].includes(o.status)) throw new Refused('there is nothing to undo');
      const was = JSON.parse(o.subject), r = f.gate.find(g => g.id === was.rule); if (was.undoOf || was.facade !== f.name || !r?.undo) throw new Refused('this has no undo');
      const want = undoCall(r, was, o.body ?? null, o.snapshot ?? {}); if (canonical(want) !== canonical(call)) throw new Refused('this is not the undo of that action');
      rule = undoRule(r, was.title); params = was.params;
    } else {
      let json: unknown; try { json = call.body ? JSON.parse(call.body) : undefined; } catch { /* describe() refuses it where it must be JSON */ }
      const at = String(call.url).split('?')[0];
      let m = await classify(call.method, at, json, f, (r, p) => this.#look(f, r, p));
      // The front holds an allowed removal when one person sends many. Asking for signatures is never less safe.
      if (m.kind === 'pass' && removes(f, call.method, at)) m = { kind: 'gate', rule: { ...f.default, method: call.method, path: at }, params: {} };
      if (m.kind !== 'gate') throw new Refused(m.kind === 'refuse' ? m.reason : 'this is not a critical action', 400);
      ({ rule, params } = m); snapshot = await this.#look(f, rule, params);
      if (sha256(canonical(snapshot)) !== told.snapshotHash) throw new Refused('the target changed after the request was signed');
    }
    const d = describe(f, rule, params, call, snapshot, { id, sentBy: told.sentBy, undoOf: told.undoOf ?? null });
    if (d.text !== b.subject) throw new Refused('what was signed does not match this action or the rules of the checker');
    const { requester, approvals } = await this.#signatures(id, sha256(b.subject), b.evidence);

    const contains = !!rule.containment && !told.undoOf, counted = rule.counted !== false;
    if (rule.holdSeconds) {
      // The hold starts when a checker first sees enough signatures. The front cannot backdate it.
      if (approvals < rule.approvals) throw new Refused('the signatures are not enough');
      let h = await this.bao.get<{ until: number }>(`holds/${id}`);
      if (!h) { const until = Date.now() + rule.holdSeconds * 1000; try { await this.bao.put(`holds/${id}`, { until }, 0); this.audit('hold-started', { id, until, title: d.subject.title }, true); } catch (e) { if (!(e instanceof Conflict)) throw e; } h = (await this.bao.get(`holds/${id}`))!; }
      if (h.data.until > Date.now()) return { status: 'holding', until: h.data.until };
    }
    const auth = await this.login(f); // Before the claim, because this can be slow.

    // Claim it. One write decides freeze, cap and "nobody else runs anything now", for all sites together.
    const at = Date.now(), path = String(call.url).split('?')[0];
    const refused = await this.#change<Outcome | null>(s => {
      if (s.freeze && !contains) return { status: 'frozen' };
      if (s.running) return { status: 'running' };
      const list = (s.usage[f.name] ?? []).filter(u => u.at > at - 24 * HOUR), hour = list.filter(u => u.at > at - HOUR).length;
      const over = counted && (hour + 1 > this.cfg.caps.hour || list.length + 1 > this.cfg.caps.day);
      if (approvals < (over ? rule.overCapApprovals : rule.approvals)) return over ? { status: 'needs-approval', error: 'the cap is reached' } : { status: 'stopped', error: 'the signatures are not enough' };
      if (counted) list.push({ at, id }); s.usage[f.name] = list;
      s.running = { id, node: this.node, at, facade: f.name, method: call.method, path };
      return null;
    });
    if (refused) { if (refused.status !== 'running') this.audit('not-run', { id, ...refused }, true); return refused; }

    const release = (alsoUsage: boolean) => this.#change(s => { if (s.running?.id === id && s.running.at === at) s.running = null; if (alsoUsage) s.usage[f.name] = (s.usage[f.name] ?? []).filter(u => !(u.id === id && u.at === at)); });
    const run: Run = { status: 'running', subject: b.subject, body: d.body, snapshot, node: this.node, at }; let version: number;
    try { version = await this.bao.put(`runs/${id}`, run, 0); }
    catch (e) { await release(true); if (!(e instanceof Conflict)) throw e; return this.#told((await this.bao.get<Run>(`runs/${id}`))!.data, b.subject); }

    let end: Partial<Run>;
    const last = await this.state().catch(() => null);
    if (!last || last.data.running?.id !== id || last.data.running.at !== at || (last.data.freeze && !contains) || Date.now() - at > START_WITHIN) end = { status: 'failed', error: 'Stopped by a freeze or a slow network, before anything was sent.' };
    else {
      this.audit('running', { id, rule: rule.id, title: d.subject.title, method: call.method, url: call.url, requester, approvals });
      try {
        const res = await fetch(f.upstream + call.url, { method: call.method, body: d.body ?? undefined, redirect: 'manual', signal: AbortSignal.timeout(SEND_TIMEOUT), headers: { ...(call.contentType && { 'content-type': call.contentType }), ...(b.accept && { accept: b.accept }), ...auth } });
        const buf = Buffer.from(await res.arrayBuffer()), headers = Object.fromEntries(['content-type', 'location'].flatMap(h => res.headers.get(h) ? [[h, res.headers.get(h)!]] : []));
        const response = { status: res.status, headers, body: buf.length < 200_000 ? buf.toString('base64') : '' };
        // A redirect can mean "done" or "please sign in". Never report it as done.
        end = res.status >= 500 || (res.status >= 300 && res.status < 400) ? { status: 'unknown', error: `${f.name} answered HTTP ${res.status}. Check the system by hand.`, response } : res.status >= 400 ? { status: 'failed', error: `${f.name} answered HTTP ${res.status}`, response } : { status: 'done', response };
        end.http = res.status;
      } catch (e: any) { end = { status: 'unknown', error: `No clear answer (${e.message}). Check the system by hand.` }; }
    }
    Object.assign(run, end, { finished: Date.now() });
    this.audit(run.status, { id, title: d.subject.title, http: run.http, error: run.error }, run.status !== 'done');
    await this.bao.put(`runs/${id}`, run, version);
    if (original && run.status === 'done') await this.bao.put(`runs/${told.undoOf}`, { ...original.data, undoneBy: id }, original.version).catch(e => this.audit('undo-not-noted', { id, error: e.message }, true));
    await release(false);
    return this.#told(run, b.subject);
  }
  #told(r: Run, subject: string): Outcome {
    if (r.subject && r.subject !== subject) throw new Refused('this number was used for another action');
    return { status: r.status, error: r.error, http: r.http, response: r.response ?? null };
  }
  /** Ends what a dead checker left behind. It is never sent again: nobody knows how far it came. */
  async recover() {
    const { data } = await this.state(2000), l = data.running; if (!l || Date.now() - l.at < this.stale) return;
    const r = await this.bao.get<Run>(`runs/${l.id}`);
    if (!r || r.data.status === 'running') {
      try { await this.bao.put(`runs/${l.id}`, { ...(r?.data ?? { node: l.node, at: l.at }), status: 'unknown', finished: Date.now(), error: `The checker "${l.node}" stopped while this ran. Check the system by hand.` }, r?.version ?? 0); }
      catch (e) { if (e instanceof Conflict) return; throw e; }
      this.audit('unknown', { id: l.id, lost: l.node }, true);
    }
    await this.#change(s => { if (s.running?.id === l.id && s.running.at === l.at) s.running = null; });
  }

  // ---- Freeze ---------------------------------------------------------------------------------
  async freeze(e: Evidence) {
    const { who, p } = await this.#signer(e, await this.approvers()), id = sha256(e.payload); if (p.type !== 'freeze') throw new Refused('not a freeze');
    const did = await this.#change(s => { if (s.freeze) return false; if (s.frozenBefore.includes(id)) throw new Refused('this signature was used before'); s.freeze = { id, by: who.id, at: Date.now(), lifts: [] }; s.frozenBefore = [...s.frozenBefore, id].slice(-200); return true; });
    if (did) this.audit('frozen', { by: who.name }, true);
  }
  async unfreeze(e: Evidence) {
    const { who, p } = await this.#signer(e, await this.approvers());
    const left = await this.#change(s => {
      const z = s.freeze; if (!z) throw new Refused('nothing is frozen', 409);
      if (p.type !== 'unfreeze' || p.items[0]?.id !== z.id) throw new Refused('this signature is for another freeze');
      if (z.by === who.id || z.lifts.includes(who.id)) throw new Refused('two other people have to lift the freeze');
      z.lifts.push(who.id); if (z.lifts.length >= 2) s.freeze = null; return 2 - z.lifts.length;
    });
    this.audit(left > 0 ? 'freeze-lift-signed' : 'freeze-lifted', { by: who.name }, true);
  }

  // ---- For the front and the webhook ------------------------------------------------------------
  async status() {
    const [{ data }, approvers] = await Promise.all([this.state(3000), this.approvers()]), now = Date.now();
    return { node: this.node, freeze: data.freeze, approvers, proposals: await this.waiting(), usage: Object.fromEntries(Object.entries(data.usage).map(([k, l]) => [k, { hour: l.filter(u => u.at > now - HOUR).length, day: l.filter(u => u.at > now - 24 * HOUR).length }])) };
  }
  async running(): Promise<Running | null> { const l = (await this.state(3500)).data.running; return l && Date.now() - l.at < this.stale ? l : null; }
  /** Somebody registered a key at the front. It counts for nothing until two approvers have signed for it. */
  async propose(p: Proposal) {
    if (!/^[\w-]{4,40}$/.test(p.id) || !/^[\w-]{10,400}$/.test(p.key?.id) || typeof p.name !== 'string' || !p.name || p.name.length > 80 || typeof p.key.pubkey !== 'string' || p.key.pubkey.length > 2000
      || !Array.isArray(p.roles) || !p.roles.length || p.roles.some(r => !['requester', 'approver', 'engineer', 'duty'].includes(r))) throw new Refused('proposal refused', 400);
    const clean: Proposal = { id: p.id, name: p.name, roles: p.roles, key: { id: p.key.id, pubkey: p.key.pubkey } }, code = codeOf(clean);
    if (!this.cfg.checkerNode!.founders?.includes(code)) await this.#openList(open => { if (!(code in open) && Object.keys(open).length >= MAX_OPEN) throw new Refused('too many keys are waiting', 429); open[code] = Date.now(); });
    try { await this.bao.put(`proposals/${code}`, { p: clean, at: Date.now(), state: 'open', evidence: [] }, 0); } catch (e) { if (!(e instanceof Conflict)) throw e; }
    this.audit('key-proposed', { name: p.name, roles: p.roles, code }, true);
  }
  /** The list of waiting keys. Old ones drop out, so it cannot fill up for good. */
  async #openList(f: (open: Record<string, number>) => void) {
    for (let i = 0; i < 20; i++) {
      const s = await this.bao.get<{ open: Record<string, number> }>('open-proposals'), open = Object.fromEntries(Object.entries(s?.data.open ?? {}).filter(([, at]) => at > Date.now() - PROPOSAL_LIFE));
      f(open);
      try { await this.bao.put('open-proposals', { open }, s?.version ?? 0); return; } catch (e) { if (!(e instanceof Conflict)) throw e; await new Promise(r => setTimeout(r, Math.random() * 60 * (i + 1))); }
    }
    throw new Refused('too busy, try again', 503);
  }
  async waiting() {
    const open = (await this.bao.get<{ open: Record<string, number> }>('open-proposals'))?.data.open ?? {}, out: (Proposal & { code: string; at: number; signed: string[] })[] = [], list = await this.approvers();
    for (const [code, at] of Object.entries(open)) {
      if (at <= Date.now() - PROPOSAL_LIFE) continue;
      const x = (await this.bao.get<Pending>(`proposals/${code}`))?.data; if (!x || x.state !== 'open') continue;
      out.push({ ...x.p, code, at, signed: x.evidence.flatMap(e => list.find(a => a.keys.some(k => k.id === e.response?.id))?.id ?? []) });
    }
    return out;
  }
  async #pending(e: Evidence, type: 'confirm-key' | 'refuse-key') {
    const { who, p } = await this.#signer(e, await this.approvers()), code = String(p.items?.[0]?.id);
    if (p.type !== type || p.holder !== who.id || p.items.length !== 1 || p.items[0].digest !== code || !/^[0-9a-f]{64}$/.test(code)) throw new Refused('this signature is for something else');
    if (!who.roles.includes('approver')) throw new Refused(`${who.name} may not decide about keys`);
    const x = await this.bao.get<Pending>(`proposals/${code}`); if (!x || x.data.state !== 'open' || x.data.at <= Date.now() - PROPOSAL_LIFE || codeOf(x.data.p) !== code) throw new Refused('this key is not waiting', 404);
    return { who, code, x };
  }
  async #close(code: string, data: Pending, version: number) { await this.bao.put(`proposals/${code}`, data, version); if (data.state !== 'open') await this.#openList(o => { delete o[code]; }); }
  async confirm(e: Evidence): Promise<{ added: boolean }> {
    const { who, code, x } = await this.#pending(e, 'confirm-key'), p = x.data.p;
    if (who.id === p.id) throw new Refused('somebody else has to confirm this key');
    const now = await this.bao.get<Admissions>('approvers'), doc = now?.data ?? { records: [], revoked: [] }, list = await this.approvers();
    if (doc.revoked.some(r => r.key === p.key.id)) throw new Refused('this key was removed before');
    if (list.some(a => (a.id === p.id) !== (a.name === p.name) || (a.id === p.id && canonical([...a.roles].sort()) !== canonical([...p.roles].sort())))) throw new Refused('this name or number is taken, with other details');
    const evidence = [e];
    for (const old of x.data.evidence) { const signer = await this.#vouches(old, p, list); if (signer && signer !== who.id) evidence.push(old); }
    const added = evidence.length >= 2;
    if (added) await this.bao.put('approvers', { ...doc, records: [...doc.records, { p, evidence }] }, now?.version ?? 0);
    await this.#close(code, { ...x.data, evidence, state: added ? 'done' : 'open' }, x.version);
    this.audit(added ? 'approver-key-added' : 'approver-key-signed', { name: p.name, roles: p.roles, by: who.name }, true);
    return { added };
  }
  async refuse(e: Evidence) {
    const { who, code, x } = await this.#pending(e, 'refuse-key');
    await this.#close(code, { ...x.data, state: 'rejected' }, x.version); this.audit('approver-key-refused', { name: x.data.p.name, by: who.name }, true);
  }
  /** Removing only ever takes rights away, so the server's console is enough. */
  async revoke(name: string) {
    const a = (await this.approvers()).find(a => a.name === name); if (!a) throw new Refused('no such person', 404);
    const now = await this.bao.get<Admissions>('approvers'), doc = now?.data ?? { records: [], revoked: [] };
    await this.bao.put('approvers', { ...doc, revoked: [...doc.revoked, ...a.keys.map(k => ({ key: k.id, after: doc.records.length }))] }, now?.version ?? 0); this.audit('approver-removed', { name }, true);
  }
}
