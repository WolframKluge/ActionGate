import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';
import type { BaoConfig } from './bao.ts';
import type { Tls } from './net.ts';
import type { AllowRule, DenyRule, GateRule } from './rules.ts';

export type Credential =
  /** Checker only. A login from OpenBao: `field` of the answer at `path`. With `body` it is created, without it is read. */
  { type: 'bao'; path: string; field: string; body?: unknown; header?: string; prefix?: string } |
  { type: 'passthrough' } | { type: 'header'; name: string; env: string } |
  /** Read again for each use, so a rotated token is picked up. */
  { type: 'bearer-file'; path: string } |
  /** The client proves itself with a private key, never with a secret: an administrator can read a secret back from the system. */
  { type: 'oauth'; tokenUrl: string; clientId: string; keyFile: string; audience?: string };
/** Kubernetes and OpenShift: the API server asks the gate about critical changes that did not come through the facade. */
export type Webhook = {
  /** "audit" lets everything pass and raises alerts. Start there. */
  mode: 'audit' | 'enforce';
  name: string; listen: number; host?: string; url: string; caFile: string; tls: { cert: string; key: string };
  /** Environment variable with a long random value. It is part of the webhook's address. */
  env: string;
  /** The gate's own user in the cluster. */
  user: string;
  /** The cluster's own controllers. "*" at the end matches a prefix. */
  trusted: string[];
  /** Namespaces whose pods may use the node itself, such as for a storage driver. System namespaces always may. */
  privilegedNamespaces?: string[];
};
/** Asks the system who the caller is, with the caller's own credential. Nobody unknown can place a request. */
export type CallerCheck = ({ method: string; path: string; body?: unknown; user: string } |
  /** OAuth token introspection (RFC 7662), with the client from "credential". Works for every kind of token. */
  { introspect: string; user: string }) &
  /** Only people with one of these groups or roles may ask for a critical action. "field" is in the same answer as "user". */
  { require: { field: string; any: string[] } };
export type Facade = {
  caller: CallerCheck;
  /** Removals that pass without approval, counted for each person: alert at one number, hold above the other. */
  watch?: { minutes: number; alert: number; hold: number };
  /** A file with deny, allow, gate and default, so that the front and the checkers use the same rules. */
  rulesFile?: string;
  /** The certificate authority of the system behind, if it is not a public one. */
  upstreamCaFile?: string;
  kind?: 'http' | 'kubernetes'; tls?: { cert: string; key: string }; webhook?: Webhook; deny?: DenyRule[];
  name: string; listen: number; host?: string; upstream: string; hook?: boolean;
  credential: Credential; allow: AllowRule[]; gate: GateRule[]; default: Omit<GateRule, 'method' | 'path'>;
};
export type Config = {
  /** Front: send signed actions to these checkers. Without this, the front runs them itself. */
  checkers?: { urls: string[]; tls: Tls };
  /** Checker only. */
  checkerNode?: { name: string; listen: number; host?: string; tls: Tls; fronts: string[]; lockStaleMs?: number;
    /** Codes of the first approvers' keys, from `checker proposals`. */
    founders?: string[] };
  bao?: BaoConfig;
  /** For the approval console. Without it, something in front has to speak HTTPS. */
  tls?: { cert: string; key: string };
  publicUrl: string; listen: number; host?: string; db: string;
  caps: { hour: number; day: number };
  /** true accepts passkeys that a cloud account copies between devices. Whoever takes that account has the key. */
  allowSyncedPasskeys?: boolean;
  approvalTtlSeconds: number; auditWebhook?: string | null; facades: Facade[];
};

export function loadConfig(file: string): Config & { hash: string } {
  let text = readFileSync(file, 'utf8');
  const c = JSON.parse(text) as Config;
  for (const f of c.facades) if (f.rulesFile) { const r = readFileSync(f.rulesFile, 'utf8'); text += r; Object.assign(f, JSON.parse(r)); }
  const bad = (m: string): never => { throw new Error(`${file}: ${m}`); };
  if (!(c.caps?.hour > 0 && c.caps?.day > 0)) bad('caps.hour and caps.day must be above 0');
  if (!(c.approvalTtlSeconds > 0)) bad('approvalTtlSeconds must be above 0');
  const u = new URL(c.publicUrl);
  if (u.protocol !== 'https:' && u.hostname !== 'localhost') bad('publicUrl must be https (security keys need it), except on localhost');
  if (c.checkerNode && !(c.checkerNode.fronts?.length && c.bao?.urls.length)) bad('a checker needs "fronts" and "bao"');
  for (const f of c.facades) {
    if (!f.default) bad(`${f.name}: "default" is required; it decides what happens to unknown writes`);
    if (f.credential.type === 'bao' ? !c.bao || !c.checkerNode : !!c.checkerNode) bad(`${f.name}: a checker takes its login from OpenBao, and only a checker does`);
    if (!c.checkerNode && (!f.caller || !('path' in f.caller || 'introspect' in f.caller) || !f.caller.user)) bad(`${f.name}: "caller" is required; without it, strangers can place requests`);
    for (const r of [...f.gate, f.default]) {
      if (!r.id || !Number.isInteger(r.approvals) || !Number.isInteger(r.overCapApprovals)) bad(`${f.name}/${r.id}: approvals and overCapApprovals are required`);
      if (r.approvals < 0 || r.overCapApprovals < r.approvals) bad(`${f.name}/${r.id}: overCapApprovals must be at least approvals, and neither below 0`);
      if (r.overCapApprovals < 1 && r.counted !== false) bad(`${f.name}/${r.id}: past the cap somebody else must approve`);
    }
    for (const a of f.allow) if (a.path === '/**') bad(`${f.name}: an allow rule for everything switches the gate off`);
    if (f.webhook && f.kind !== 'kubernetes') bad(`${f.name}: webhook is for kind "kubernetes"`);
    if (f.webhook && !/^[\w-]{24,}$/.test(process.env[f.webhook.env] ?? '')) bad(`${f.name}: ${f.webhook.env} must hold at least 24 letters and digits`);
    if (f.caller && 'introspect' in f.caller && f.credential.type !== 'oauth') bad(`${f.name}: introspect needs an oauth credential`);
    if (f.credential.type === 'oauth' && (!f.credential.keyFile || 'env' in f.credential)) bad(`${f.name}: the oauth client signs in with "keyFile", not with a secret`);
    if (!c.checkerNode && !(f.caller.require?.field && f.caller.require.any?.length)) bad(`${f.name}: "caller.require" must name who may ask for critical actions`);
    if ('env' in f.credential && !process.env[f.credential.env]) bad(`${f.name}: environment variable ${f.credential.env} is empty`);
  }
  const own = c.facades.flatMap(f => f.upstreamCaFile ? [readFileSync(f.upstreamCaFile, 'utf8')] : []);
  if (own.length) setDefaultCACertificates([...getCACertificates('default'), ...own]);
  return { ...c, hash: createHash('sha256').update(text).digest('hex') };
}
