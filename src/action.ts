// What the front and the checker must see in exactly the same way: the text that people sign, and what a signature proves.
import { createHash } from 'node:crypto';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import type { Facade } from './config.ts';
import { canonical, fill, fillPath, redact, strip, template } from './rules.ts';
import type { GateRule } from './rules.ts';

export const sha256 = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
export class Refused extends Error { status: number; constructor(m: string, status = 403) { super(m); this.status = status; } }
export type Role = 'requester' | 'approver' | 'engineer' | 'duty';
export type SignType = 'login' | 'request' | 'approve' | 'reject' | 'freeze' | 'unfreeze' | 'confirm-key' | 'refuse-key';
export type Payload = { type: SignType; holder: string | null; items: { id: string; digest: string }[]; nonce: string; issued: number };
export type Evidence = { payload: string; response: any };
/** A new key as registered. Its code is the digest of all of it, so a signature over the code covers person, roles and key. */
export type Proposal = { id: string; name: string; roles: Role[]; key: { id: string; pubkey: string } };
export const codeOf = (p: Proposal) => sha256(canonical({ id: p.id, name: p.name, roles: p.roles, key: { id: p.key.id, pubkey: p.key.pubkey } }));
export type Call = { method: string; url: string; contentType: string | null; body: string | null };

/** The description that people sign. The checker makes it again from the call itself, so a hacked front cannot dress it up. */
export function describe(f: Facade, rule: GateRule, params: Record<string, string>, call: Call, snapshot: Record<string, unknown>, extra: { id: string; sentBy: string; undoOf: string | null }) {
  let { body } = call, shown: unknown = body;
  // Kubernetes accepts YAML and binary bodies. Approvers cannot check those, so a critical call must be JSON.
  // Parse and write JSON again: what was checked is what gets sent, without duplicate keys.
  if (body && (f.kind === 'kubernetes' || /json/i.test(call.contentType ?? ''))) try { const j = strip(JSON.parse(body), extra.undoOf ? [] : rule.drop); body = JSON.stringify(j); shown = redact(j); }
    catch { throw new Refused(f.kind === 'kubernetes' ? 'a critical action must be sent as JSON, so that approvers can read it' : 'body is not valid JSON', 400); }
  else if (body) shown = `[${Buffer.byteLength(body)} bytes of ${call.contentType ?? 'unknown type'}, not shown]`;
  const subject = { ...extra, facade: f.name, rule: rule.id, label: rule.label, title: rule.title ? fill(rule.title, { ...params, ...snapshot, body: shown }) : call.url, params,
    replaces: f.kind === 'kubernetes' && call.method === 'PUT', method: call.method, url: call.url, contentType: call.contentType, body: shown, bodyHash: sha256(body ?? ''),
    before: redact(snapshot), snapshotHash: sha256(canonical(snapshot)) };
  return { subject, text: canonical(subject), body };
}

/** The same rule with the terms for undoing it. */
export const undoRule = (rule: GateRule, title?: string): GateRule => ({ ...rule, ...(title !== undefined && { label: `Undo: ${rule.label}`, title }), approvals: rule.undo!.approvals, overCapApprovals: Math.max(1, rule.undo!.approvals), counted: false, holdSeconds: 0 });
export function undoCall(rule: GateRule, subject: any, body: string | null, snapshot: Record<string, unknown>): Call {
  const ctx = { ...subject.params, ...snapshot, body: body ? JSON.parse(body) : undefined };
  let url: string; try { url = fillPath(rule.undo!.path, subject.params, ctx); } catch (e: any) { throw new Refused(`this cannot be undone here: ${e.message}`, 409); }
  return { method: rule.undo!.method, url, contentType: 'application/json', body: rule.undo!.body === undefined ? null : JSON.stringify(template(rule.undo!.body, ctx)) };
}

export async function verifySignature(e: Evidence, key: { id: string; pubkey: string; counter: number }, origin: string) {
  const v = await verifyAuthenticationResponse({ response: e.response, expectedChallenge: Buffer.from(sha256(e.payload), 'hex').toString('base64url'), expectedOrigin: origin, expectedRPID: new URL(origin).hostname, requireUserVerification: true,
    credential: { id: key.id, publicKey: new Uint8Array(Buffer.from(key.pubkey, 'base64')), counter: key.counter } }).catch(x => { throw new Refused(`signature refused: ${x.message}`, 401); });
  if (!v.verified) throw new Refused('signature refused', 401);
  return v.authenticationInfo.newCounter;
}
export type Outcome = { status: 'done' | 'failed' | 'unknown' | 'stopped' | 'running' | 'holding' | 'frozen' | 'needs-approval'; error?: string; until?: number; http?: number; response?: { status: number; headers: Record<string, string>; body: string } | null };
