// Kubernetes and OpenShift: catches critical changes that go around the facade, straight to the API server.
// The webhook uses the facade's own rules, so there is one list of critical actions.
import https from 'node:https';
import { readFileSync } from 'node:fs';
import type { Facade } from './config.ts';
import { canonical, candidates, globIs } from './rules.ts';
import { sha256 } from './action.ts';

export type Running = { facade: string; method: string; path: string };
/** What the webhook needs from the program it runs in: the gate itself, or a checker. */
export type Host = { own(f: Facade, method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<Response>; running(): Promise<Running | null>;
  s: { meta(k: string): any; setMeta(k: string, v: unknown): void; audit(type: string, data: object, alert?: boolean): void } };
type Review = { uid: string; operation: string; name?: string; namespace?: string; subResource?: string; requestSubResource?: string; dryRun?: boolean; userInfo?: { username?: string };
  resource: { group: string; version: string; resource: string }; requestResource?: { group: string; version: string; resource: string } };

const METHODS: Record<string, string[]> = { CREATE: ['POST'], UPDATE: ['PUT', 'PATCH'], DELETE: ['DELETE'], CONNECT: ['GET', 'POST'] };

/** The addresses that this change has in the API: the object itself, and the list it belongs to. */
export function pathsOf(q: Review, res = q.requestResource ?? q.resource) {
  const isNs = !res.group && res.resource === 'namespaces', sub = q.requestSubResource ?? q.subResource;
  const list = `${res.group ? `/apis/${res.group}` : '/api'}/${res.version}${q.namespace && !isNs ? `/namespaces/${q.namespace}` : ''}/${res.resource}`;
  return { list, item: q.name ? `${list}/${q.name}${sub ? `/${sub}` : ''}` : list };
}

export function review(c: Running | null, f: Facade, q: Review): { allowed: boolean; message?: string; bypass?: { user: string; operation: string; path: string; rule: string } } {
  const w = f.webhook!, user = q.userInfo?.username ?? '', methods = METHODS[q.operation] ?? ['POST'];
  if (q.dryRun || w.trusted.some(t => globIs(t, user))) return { allowed: true };
  // Judge the address that was called, and the one the API server translated it to.
  const all = [pathsOf(q), pathsOf(q, q.resource)];
  const paths = all.flatMap(p => q.operation === 'CREATE' && !(q.requestSubResource ?? q.subResource) ? [p.list] : [p.item]);
  if (c && c.facade === f.name && user === w.user) {
    const at = c.path.replace(/\/$/, ''), collection = c.method === 'DELETE' && all.some(p => p.list === at);
    const same = collection || (q.operation === 'CREATE' ? all.some(p => p.list === at || p.item === at) && ['POST', 'PUT', 'PATCH'].includes(c.method) : methods.includes(c.method) && all.some(p => p.item === at));
    if (same) return { allowed: true };
  }
  for (const path of paths) for (const m of methods) {
    const no = candidates(m, path, f.deny ?? [])[0]?.rule, hit = candidates(m, path, f.gate)[0]?.rule;
    if (!no && !hit) continue;
    const message = no ? `Refused by ActionGate: ${no.reason}` : `ActionGate: "${hit!.label}" needs signatures. Send it through the ActionGate address of this cluster, not straight to the API server.`;
    return { allowed: false, message, bypass: { user, operation: q.operation, path, rule: no ? 'deny' : hit!.id } };
  }
  return { allowed: true };
}

export function webhookServer(e: Host, f: Facade) {
  const w = f.webhook!, address = `/admit/${process.env[w.env]}`;
  return https.createServer({ cert: readFileSync(w.tls.cert), key: readFileSync(w.tls.key) }, async (req, res) => {
    try {
      if (req.method !== 'POST' || req.url!.split('?')[0] !== address) return void res.writeHead(404).end();
      const parts: Buffer[] = []; let n = 0; for await (const c of req) { n += c.length; if (n > 8 * 1024 * 1024) return void res.writeHead(413).end(); parts.push(c); }
      const q = JSON.parse(Buffer.concat(parts).toString()).request as Review, r = review(q.userInfo?.username === w.user && !q.dryRun ? await e.running() : null, f, q);
      if (r.bypass) e.s.audit(w.mode === 'enforce' ? 'bypass-refused' : 'bypass-seen', { facade: f.name, ...r.bypass }, true);
      const allowed = r.allowed || w.mode === 'audit';
      res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ apiVersion: 'admission.k8s.io/v1', kind: 'AdmissionReview', response: { uid: q.uid, allowed, ...(!allowed && { status: { code: 403, message: r.message } }), ...(allowed && !r.allowed && { warnings: [`${r.message} (only a warning for now)`.slice(0, 250)] }) } }));
    } catch (x) { console.error(x); res.writeHead(500).end(); } // The API server reads an error as "no", because failurePolicy is Fail.
  });
}

/** Which resources the API server has to ask about, worked out from the gate and deny rules. */
export function webhookRules(f: Facade) {
  const out = new Map<string, { group: string; resource: string; ops: Set<string> }>();
  for (const r of [...f.gate, ...(f.deny ?? [])].filter(x => x.webhook !== false)) {
    const m = /^\/(?:api|apis\/([^/{}]+))\/[^/]+(?:\/namespaces\/\{[^/]+\}(?=\/[^/*]))?\/([^/{}*]+)(?:\/\{[^/]+\}(?:\/([^/{}*]+)(?:\/\*\*)?)?)?$/.exec(r.path);
    if (!m) throw new Error(`rule "${r.path}" cannot become a webhook rule; set "webhook": false, or name one resource`);
    const [, group = '', name, sub] = m, resource = sub ? `${name}/${sub}` : name, connect = ['exec', 'attach', 'portforward', 'proxy'].includes(sub ?? '');
    const k = `${group}|${resource}`, o = out.get(k) ?? { group, resource, ops: new Set<string>() }; out.set(k, o);
    const has = (x: string) => r.method === '*' || r.method.split('|').includes(x);
    if (connect) o.ops.add('CONNECT'); else { if (has('POST')) o.ops.add('CREATE'); if (has('PUT') || has('PATCH')) o.ops.add('UPDATE'); if (has('DELETE')) o.ops.add('DELETE'); }
  }
  return [...out.values()].map(o => ({ apiGroups: [o.group], apiVersions: ['*'], resources: [o.resource], operations: [...o.ops].sort(), scope: '*' }));
}

export function webhookConfig(f: Facade) {
  const w = f.webhook!, q = JSON.stringify, user = 'request.userInfo.username';
  const own = w.trusted.map(t => t.endsWith('*') ? `${user}.startsWith(${q(t.slice(0, -1))})` : `${user} == ${q(t)}`).join(' || ');
  return { apiVersion: 'admissionregistration.k8s.io/v1', kind: 'ValidatingWebhookConfiguration', metadata: { name: w.name },
    webhooks: [{ name: 'critical-actions.actiongate.local', admissionReviewVersions: ['v1'], sideEffects: 'None', timeoutSeconds: 5, matchPolicy: 'Equivalent',
      // In audit mode, a gate that is down must not stop anything.
      failurePolicy: w.mode === 'enforce' ? 'Fail' : 'Ignore',
      clientConfig: { url: `${w.url.replace(/\/$/, '')}/admit/${process.env[w.env]}`, caBundle: readFileSync(w.caFile).toString('base64') },
      // Checked inside the API server, so the cluster's own controllers keep working while the gate is down.
      matchConditions: own ? [{ name: 'not-the-clusters-own-controllers', expression: `!(${own})` }] : [],
      rules: webhookRules(f) }] };
}

/** The gate's own account. It needs every right that it hands out, so it is a cluster administrator. */
export function identity(f: Facade) {
  const m = /^system:serviceaccount:([^:]+):([^:]+)$/.exec(f.webhook!.user); if (!m) return [];
  const [, namespace, name] = m;
  return [{ apiVersion: 'v1', kind: 'Namespace', metadata: { name: namespace } }, { apiVersion: 'v1', kind: 'ServiceAccount', metadata: { name, namespace } },
    { apiVersion: 'rbac.authorization.k8s.io/v1', kind: 'ClusterRoleBinding', metadata: { name: 'actiongate' }, roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'ClusterRole', name: 'cluster-admin' }, subjects: [{ kind: 'ServiceAccount', name, namespace }] },
    // OpenBao may do one thing: make short-lived tokens for the gate's account.
    { apiVersion: 'v1', kind: 'ServiceAccount', metadata: { name: 'openbao', namespace } },
    { apiVersion: rbac, kind: 'Role', metadata: { name: 'actiongate-token', namespace }, rules: [{ apiGroups: [''], resources: ['serviceaccounts/token'], resourceNames: [name], verbs: ['create'] }] },
    { apiVersion: rbac, kind: 'RoleBinding', metadata: { name: 'actiongate-token', namespace }, roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'Role', name: 'actiongate-token' }, subjects: [{ kind: 'ServiceAccount', name: 'openbao', namespace }] },
    // The front only reads what it shows to approvers.
    { apiVersion: 'v1', kind: 'ServiceAccount', metadata: { name: 'front', namespace } },
    { apiVersion: rbac, kind: 'ClusterRole', metadata: { name: 'actiongate-front' }, rules: reads(f) },
    { apiVersion: rbac, kind: 'ClusterRoleBinding', metadata: { name: 'actiongate-front' }, roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'ClusterRole', name: 'actiongate-front' }, subjects: [{ kind: 'ServiceAccount', name: 'front', namespace }] },
    // Logins that do not run out, for the two programs outside the cluster. The webhook limits what they are good for.
    // They come after the accounts, because Kubernetes deletes a login without an account.
    ...['openbao', 'front'].map(n => ({ apiVersion: 'v1', kind: 'Secret', type: 'kubernetes.io/service-account-token', metadata: { name: `${n}-token`, namespace, annotations: { 'kubernetes.io/service-account.name': n } } }))];
}
const rbac = 'rbac.authorization.k8s.io/v1';
function reads(f: Facade) {
  const out = new Map<string, { apiGroups: string[]; resources: string[]; verbs: string[] }>();
  for (const g of f.gate) for (const s of Object.values(g.snapshot ?? {})) {
    const m = /^\/(?:api|apis\/([^/]+))\/[^/]+(?:\/namespaces\/\{[^/]+\}(?=\/))?\/([^/]+)/.exec(typeof s === 'string' ? s : s.path); if (m) out.set(`${m[1] ?? ''}/${m[2]}`, { apiGroups: [m[1] ?? ''], resources: [m[2]], verbs: ['get', 'list'] });
  }
  return [...out.values()];
}

/** Kubernetes never asks a webhook about webhooks, so an administrator can remove ours. This notices, alerts and puts it back. */
const WEBHOOKS = '/apis/admissionregistration.k8s.io/v1/validatingwebhookconfigurations';
export function guard(e: Host, f: Facade) {
  const base = WEBHOOKS, want = webhookConfig(f); let down = false, busy: Promise<void> | null = null, again = false;
  const list = async (path: string) => { const r = await e.own(f, 'GET', path); if (!r.ok) throw new Error(`HTTP ${r.status}`); return (await r.json() as any).items as any[]; };
  /** Says once what changed, not every few seconds. */
  const note = (key: string, now: string[], type: string, first: boolean) => {
    const before: string[] | undefined = e.s.meta(key); if (before && canonical(before) === canonical(now)) return;
    e.s.setMeta(key, now); if (before || first) e.s.audit(type, { facade: f.name, now, before: before ?? [] }, true);
  };
  /** Other webhooks can change objects, and Kubernetes asks nobody about them. */
  const others = async () => {
    const all = (await Promise.all([base, base.replace('validating', 'mutating')].map(list))).flat().filter(x => x.metadata.name !== want.metadata.name);
    note(`hooks:${f.name}`, all.map(x => `${x.metadata.name} ${sha256(canonical((x.webhooks ?? []).map((w: any) => [w.name, w.clientConfig?.url ?? w.clientConfig?.service, w.rules]))).slice(0, 12)}`).sort(), 'admission-webhooks-changed', false);
  };
  /** Without Pod Security, somebody who may only edit a namespace can take over a node. OpenShift limits that itself. */
  const pods = async () => {
    const open = (await list('/api/v1/namespaces')).filter(n => !/^kube-/.test(n.metadata.name) && !n.metadata.annotations?.['openshift.io/sa.scc.uid-range'] && !['baseline', 'restricted'].includes(n.metadata.labels?.['pod-security.kubernetes.io/enforce']) && n.metadata.name !== 'actiongate').map(n => n.metadata.name).sort();
    note(`podsec:${f.name}`, open, 'namespaces-without-pod-security', open.length > 0);
  };
  // The API server adds defaults, so compare only what we set.
  const covers = (have: any, w: any): boolean => Array.isArray(w) ? Array.isArray(have) && have.length === w.length && w.every((x, i) => covers(have[i], x)) || (!w.length && !have) : w && typeof w === 'object' ? !!have && Object.keys(w).every(k => covers(have[k], w[k])) : have === w;
  // A selector would quietly switch the webhook off for some objects.
  const narrowed = (h: any) => (h?.webhooks ?? []).some((x: any) => [x.namespaceSelector, x.objectSelector].some(s => s && canonical(s) !== '{}'));
  const look = async () => {
    try {
      const r = await e.own(f, 'GET', `${base}/${want.metadata.name}`);
      if (r.status !== 404 && !r.ok) throw new Error(`HTTP ${r.status}`);
      const have = r.status === 404 ? null : await r.json() as any;
      if (!have || narrowed(have) || !covers(have.webhooks, want.webhooks)) {
        const first = !e.s.meta(`webhook:${f.name}`);
        e.s.audit(first ? 'webhook-installed' : have ? 'webhook-changed' : 'webhook-removed', { facade: f.name, restoring: true }, !first);
        const p = have ? await e.own(f, 'PUT', `${base}/${want.metadata.name}`, { ...want, metadata: { ...want.metadata, resourceVersion: have.metadata.resourceVersion } }) : await e.own(f, 'POST', base, want);
        if (!p.ok) throw new Error(`could not restore the webhook: HTTP ${p.status} ${(await p.text()).slice(0, 300)}`);
        e.s.setMeta(`webhook:${f.name}`, true);
      }
      await others(); await pods();
      if (down) { down = false; e.s.audit('webhook-check-back', { facade: f.name }); }
    } catch (x: any) { if (!down) { down = true; e.s.audit('webhook-check-failed', { facade: f.name, error: x.message }, true); } }
  };
  // The timer and the watch may both ask. One look at a time, and one more if something happened meanwhile.
  return (): Promise<void> => {
    if (busy) { again = true; return busy; }
    return busy = (async () => { do { again = false; await look(); } while (again); })().finally(() => { busy = null; });
  };
}

/** Hears about a change to our webhook at once, instead of at the next look. Returns a function that stops it. */
export function watchWebhook(e: Host, f: Facade, check: () => Promise<void>) {
  const stop = new AbortController(), path = `${WEBHOOKS}?watch=true&fieldSelector=${encodeURIComponent(`metadata.name=${f.webhook!.name}`)}&timeoutSeconds=300`;
  (async () => {
    while (!stop.signal.aborted) {
      try { const r = await e.own(f, 'GET', path, undefined, AbortSignal.any([stop.signal, AbortSignal.timeout(310_000)])); if (r.ok) for await (const _ of r.body!) await check(); else await r.body?.cancel(); } catch { /* the timer still looks */ }
      await new Promise(r => setTimeout(r, 1000));
    }
  })();
  return () => stop.abort();
}
