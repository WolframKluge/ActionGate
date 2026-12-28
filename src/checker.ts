// The checker. It trusts nobody: not the front, not its database, not its own neighbours.
// It knows its own rules and approvers, checks each signature, claims the action in OpenBao so that it runs once, and runs it.
import type { Config, Facade } from './config.ts';
import { describe, Refused, sha256, undoCall, undoRule, verifySignature } from './action.ts';
import type { Evidence, Outcome, Payload, Role } from './action.ts';
import { Bao, Conflict } from './bao.ts';
import type { Running } from './kubernetes.ts';
import { canonical, classify, fillPath, trim } from './rules.ts';
import type { GateRule } from './rules.ts';

type Freeze = { id: string; by: string; at: number; lifts: string[] };
type State = { freeze: Freeze | null; frozenBefore: string[]; usage: Record<string, { at: number; id: string }[]>; running: (Running & { id: string; node: string; at: number }) | null };
type Run = { status: 'running' | 'done' | 'failed' | 'unknown'; subject?: string; body?: string | null; snapshot?: Record<string, unknown>; node: string; at: number; finished?: number; error?: string; http?: number; response?: Outcome['response']; undoneBy?: string };
export type Approver = { id: string; name: string; roles: Role[]; keys: { id: string; pubkey: string }[] };
export type Bundle = { subject: string; body: string | null; accept?: string; evidence: Evidence[] };

const HOUR = 3600_000, SEND_TIMEOUT = 30_000, START_WITHIN = 10_000;
/** A lock this old belongs to a checker that died. It is longer than a live one can take. */
export const LOCK_STALE = 60_000;
const EMPTY: State = { freeze: null, frozenBefore: [], usage: {}, running: null };

export class Checker {
  cfg: Config; bao: Bao; node: string; origin: string; stale: number;
  #logins = new Map<string, { value: string; until: number }>();
  constructor(cfg: Config, node: string, stale = LOCK_STALE) { this.cfg = cfg; this.bao = new Bao(cfg.bao!); this.node = node; this.origin = new URL(cfg.publicUrl).origin; this.stale = stale; }

  /** The record goes to standard output, one JSON line each, for the system journal and from there to monitoring. */
  audit(type: string, data: object, alert = false) { console.log(JSON.stringify({ at: new Date().toISOString(), node: this.node, type, alert, ...data })); }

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
  async approvers(): Promise<Approver[]> { return (await this.bao.get<{ list: Approver[] }>('approvers'))?.data.list ?? []; }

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
  async own(f: Facade, method: string, path: string, body?: unknown) {
    return fetch(f.upstream + path, { method, headers: { ...await this.login(f), accept: 'application/json', 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual', signal: AbortSignal.timeout(10_000) });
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
      const m = await classify(call.method, String(call.url).split('?')[0], json, f, (r, p) => this.#look(f, r, p));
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
    return { node: this.node, freeze: data.freeze, approvers, usage: Object.fromEntries(Object.entries(data.usage).map(([k, l]) => [k, { hour: l.filter(u => u.at > now - HOUR).length, day: l.filter(u => u.at > now - 24 * HOUR).length }])) };
  }
  async running(): Promise<Running | null> { const l = (await this.state(3500)).data.running; return l && Date.now() - l.at < this.stale ? l : null; }
  /** Somebody registered a key at the front. It counts for nothing until it is accepted at a checker. */
  async propose(p: { id: string; name: string; roles: Role[]; key: { id: string; pubkey: string } }) {
    if (!/^[\w-]{4,40}$/.test(p.id) || !/^[\w-]{10,400}$/.test(p.key?.id) || typeof p.name !== 'string' || p.name.length > 80 || (await this.bao.list('proposals')).length > 100) throw new Refused('proposal refused', 400);
    try { await this.bao.put(`proposals/${sha256(p.key.id).slice(0, 16)}`, { id: p.id, name: p.name, roles: p.roles, key: { id: p.key.id, pubkey: p.key.pubkey } }, 0); } catch (e) { if (!(e instanceof Conflict)) throw e; }
    this.audit('key-proposed', { name: p.name, roles: p.roles, fingerprint: sha256(p.key.pubkey).slice(0, 16) }, true);
  }
  async accept(code: string) {
    const p = (await this.bao.get(`proposals/${code}`))?.data; if (!p) throw new Refused('no such proposal', 404);
    const now = await this.bao.get<{ list: Approver[] }>('approvers'), list = now?.data.list ?? []; let a = list.find(x => x.id === p.id);
    if (a && (a.name !== p.name || canonical([...a.roles].sort()) !== canonical([...p.roles].sort()))) throw new Refused('a person with this number exists, with another name or other roles');
    if (!a) list.push(a = { id: p.id, name: p.name, roles: p.roles, keys: [] }); if (!a.keys.some(k => k.id === p.key.id)) a.keys.push(p.key);
    await this.bao.put('approvers', { list }, now?.version ?? 0); this.audit('approver-key-added', { name: p.name, roles: p.roles }, true); return a;
  }
  async revoke(name: string) {
    const now = await this.bao.get<{ list: Approver[] }>('approvers'); if (!now?.data.list.some(a => a.name === name)) throw new Refused('no such person', 404);
    await this.bao.put('approvers', { list: now.data.list.filter(a => a.name !== name) }, now.version); this.audit('approver-removed', { name }, true);
  }
}
