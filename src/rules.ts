// Decides what a request is: pass, gate, or refuse. No I/O except the snapshot callback.
/** A path, or a path with volatile fields left out ("omit"), or one field of each list item ("pluck"). */
export type SnapshotSpec = string | { path: string; omit?: string[]; pluck?: string };
export type Undo = { method: string; path: string; body?: unknown; approvals: number };
export type GateRule = {
  id: string; label: string; method: string; path: string;
  /** Other people who must sign, besides the requester. 0 = the requester's own key is enough. */
  approvals: number;
  /** The same, once the cap is passed. */
  overCapApprovals: number;
  holdSeconds?: number;
  /** Stops an attacker, such as disabling an account. Still works during a freeze, so a freeze cannot tie the defenders' hands. */
  containment?: boolean;
  /** false = does not use up the cap. */
  counted?: boolean;
  /** Read before the action: shown to approvers, and kept for undo. */
  snapshot?: Record<string, SnapshotSpec>;
  title?: string;
  /** Rule applies only if the JSON body differs from the snapshot in exactly these fields, with these values. */
  onlyChanges?: { snapshot: string; fields: Record<string, unknown> };
  /** Computed fields that consoles send back. They are removed before the check, and never sent on. */
  drop?: string[];
  undo?: Undo;
  /** Kubernetes: false leaves this rule out of the admission webhook, so only the facade applies it. */
  webhook?: boolean;
};
export type DenyRule = { method: string; path: string; reason: string; webhook?: boolean };
/** counted: this removes something, so calls to it are counted like a DELETE. */
export type AllowRule = { method: string; path: string; counted?: boolean };
export type Match = { kind: 'pass' } | { kind: 'refuse'; reason: string } |
  { kind: 'gate'; rule: GateRule; params: Record<string, string> };

const methodIs = (rule: string, method: string) => rule === '*' || rule.split('|').includes(method);
export const globIs = (glob: string, v: string) => glob.split('|').some(g => g.endsWith('*') ? v.startsWith(g.slice(0, -1)) : v === g);

/** Matches "/a/{x}/b", "{x=kube-*|default}" and a trailing "/**". Returns the parameters, or null. */
export function matchPath(pattern: string, path: string): Record<string, string> | null {
  const p = pattern.split('/'), s = path.split('/'), out: Record<string, string> = {};
  for (let i = 0; i < p.length; i++) {
    if (p[i] === '**') return s.length > i ? out : null;
    if (i >= s.length) return null;
    const m = /^\{(\w+)(?:=([^}]+))?\}$/.exec(p[i]);
    if (m) { if (!s[i] || (m[2] && !globIs(m[2], s[i]))) return null; out[m[1]] = s[i]; }
    else if (p[i] !== s[i]) return null;
  }
  return p.length === s.length ? out : null;
}

/** A path that two parsers could read differently must never reach the rules. */
export function ambiguousPath(path: string): string | null {
  if (!path.startsWith('/')) return 'absolute or malformed URL';
  if (/\/\/|\/\.{1,2}(\/|$)/.test(path)) return 'empty or dot segment';
  if (/[;\\\x00-\x20\x7f-\uffff]/.test(path)) return 'character that servers read in different ways';
  if (/%(2e|2f|5c|3b|25|0|1|7f)/i.test(path)) return 'encoded separator';
  if (/%(?![0-9a-f]{2})/i.test(path)) return 'broken encoding';
  // Letters and digits have no reason to be encoded, except to slip past a rule.
  if (/%(3[0-9]|4[1-9a-f]|5[0-9af]|6[1-9a-f]|7[0-9ae]|2d)/i.test(path)) return 'needlessly encoded character';
  return null;
}

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

export function candidates<T extends { method: string; path: string }>(method: string, path: string, gate: T[]) {
  return gate.flatMap(rule => {
    if (!methodIs(rule.method, method)) return [];
    // A trailing slash is the same resource on many servers.
    const params = matchPath(rule.path, path) ?? (path.length > 1 && path.endsWith('/') ? matchPath(rule.path, path.slice(0, -1)) : null);
    return params ? [{ rule, params }] : [];
  });
}

/** An allowed call that takes something away. Many of them in a row are held, one by one. */
export const removes = (f: { allow: AllowRule[] }, method: string, path: string) =>
  f.allow.some(a => (method === 'DELETE' || a.counted) && methodIs(a.method, method) && matchPath(a.path, path));

export type Watch = { minutes: number; alert: number; hold: number };
/** Adds one removal to the earlier ones, and says what that means. */
export function tally(before: number[], watch: Watch = { minutes: 10, alert: 10, hold: 25 }) {
  const now = Date.now(), list = [...before.filter(at => at > now - watch.minutes * 60_000), now].slice(-watch.hold - 1);
  return { list, alert: list.length === watch.alert, hold: list.length > watch.hold, count: list.length, minutes: watch.minutes };
}

export async function classify(method: string, path: string, body: unknown, f: { deny?: DenyRule[]; gate: GateRule[]; allow: AllowRule[]; default: Omit<GateRule, 'method' | 'path'> },
  read: (rule: GateRule, params: Record<string, string>) => Promise<Record<string, unknown>>): Promise<Match> {
  const bad = ambiguousPath(path);
  if (bad) return { kind: 'refuse', reason: bad };
  if (!/^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)$/.test(method)) return { kind: 'refuse', reason: `method ${method}` };
  const [no] = candidates(method, path, f.deny ?? []); if (no) return { kind: 'refuse', reason: no.rule.reason };
  for (const c of candidates(method, path, f.gate)) {
    if (c.rule.onlyChanges && !onlyChanges(strip(body, c.rule.drop), (await read(c.rule, c.params))[c.rule.onlyChanges.snapshot], c.rule.onlyChanges.fields)) continue;
    return { kind: 'gate', ...c };
  }
  if (SAFE.has(method)) return { kind: 'pass' };
  if (f.allow.some(a => methodIs(a.method, method) && matchPath(a.path, path))) return { kind: 'pass' };
  // An unknown write is held, not passed: a new API in the next release must not open a hole.
  return { kind: 'gate', rule: { ...f.default, method, path }, params: {} };
}

export function onlyChanges(body: unknown, before: unknown, fields: Record<string, unknown>): boolean {
  if (!isObj(body) || !isObj(before)) return false;
  // An empty value for a field that is not there changes nothing. The other way round, it clears the field.
  const changed = Object.keys(body).filter(k => canonical(body[k]) !== canonical(before[k]) && !(before[k] === undefined && ['{}', '[]', 'null'].includes(canonical(body[k]))));
  return changed.length > 0 && changed.every(k => Object.hasOwn(fields, k) && canonical(body[k]) === canonical(fields[k]));
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

export const strip = (v: unknown, drop: string[] = []) => isObj(v) ? Object.fromEntries(Object.entries(v).filter(([k]) => !drop.includes(k))) : v;

/** JSON with sorted keys, so that a digest has one meaning. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (isObj(v)) return `{${Object.keys(v).sort().filter(k => v[k] !== undefined).map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v) ?? 'null';
}

const get = (o: any, path: string) => path.split('.').reduce((a, k) => a?.[k], o);

/** Fills "{name}" in a string from the parameters and the snapshot. */
export const fill = (s: string, ctx: object) => s.replace(/\{([\w.]+)\}/g, (_, k) => String(get(ctx, k) ?? '?'));

/** Fills a path. A missing value must stop us: "/things/{name}" without a name would address every thing. */
export const fillPath = (s: string, params: Record<string, string>, ctx: object = {}) => s.replace(/\{([\w.]+)\}/g, (_, k) => {
  const v = Object.hasOwn(params, k) ? params[k] : get(ctx, k) === undefined || get(ctx, k) === null ? '' : encodeURIComponent(String(get(ctx, k)));
  if (!v || v === '.' || v === '..') throw new Error(`no value for {${k}} in ${s}`);
  return v;
});

/** Applies a snapshot rule to what the system returned. */
export function trim(v: any, spec: SnapshotSpec): unknown {
  if (typeof spec === 'string') return v;
  if (spec.pluck) { const l = Array.isArray(v) ? v : v?.items ?? []; return l.map((x: any) => get(x, spec.pluck!)).sort(); }
  const out = structuredClone(v);
  for (const p of spec.omit ?? []) { const k = p.split('.'), last = k.pop()!, o = k.reduce((a: any, b) => a?.[b], out); if (o) delete o[last]; }
  return out;
}

/** Builds an undo body. {"$from":"user"} copies a value; "omit" drops keys; "pluck" takes one field of each list item. */
export function template(t: any, ctx: object): any {
  if (typeof t === 'string') return fill(t, ctx);
  if (Array.isArray(t)) return t.map(x => template(x, ctx));
  if (!isObj(t)) return t;
  if ('$from' in t) {
    let v: any = structuredClone(get(ctx, t.$from as string));
    if (t.pluck) v = (v ?? []).map((x: any) => x[t.pluck as string]);
    if (isObj(v)) { for (const k of (t.omit as string[]) ?? []) delete v[k]; if (t.with) Object.assign(v, template(t.with, ctx)); }
    return v;
  }
  return Object.fromEntries(Object.entries(t).map(([k, v]) => [k, template(v, ctx)]));
}

const SECRET = /pass(word|wd)|secret|token|credential|private.?key|^value$/i;
/** What approvers see. Secrets are hidden, and the hidden value is still covered by the body hash. */
export function redact(v: unknown, key = ''): unknown {
  if (SECRET.test(key) && v !== null && typeof v !== 'boolean') return '[hidden]';
  if (Array.isArray(v)) return v.map(x => redact(x));
  if (isObj(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, v.kind === 'Secret' && /^(data|stringData)$/.test(k) ? '[hidden]' : redact(x, k)]));
  return v;
}
