import { DatabaseSync } from 'node:sqlite';
import { createCipheriv, createDecipheriv, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { canonical } from './rules.ts';

export { sha256 } from './action.ts';
export const id = (n = 9) => randomBytes(n).toString('base64url');

export class Store {
  db: DatabaseSync; key: Buffer;
  onAudit: (e: AuditEntry) => void = () => {};
  constructor(file: string, keyHex: string) {
    if (!/^[0-9a-f]{64}$/i.test(keyHex ?? '')) throw new Error('GATE_KEY must be 64 hex characters (openssl rand -hex 32)');
    this.key = Buffer.from(keyHex, 'hex');
    if (file !== ':memory:') mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(file);
    if (file !== ':memory:') chmodSync(file, 0o600);
    this.db.exec(`
      PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS holders(id TEXT PRIMARY KEY, name TEXT NOT NULL, roles TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS keys(id TEXT PRIMARY KEY, holder TEXT NOT NULL, pubkey TEXT NOT NULL, counter INTEGER NOT NULL, transports TEXT, status TEXT NOT NULL, confirms TEXT NOT NULL DEFAULT '[]', created INTEGER NOT NULL, mac TEXT NOT NULL DEFAULT '');
      CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, holder TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY, facade TEXT NOT NULL, rule TEXT NOT NULL, digest TEXT NOT NULL, subject TEXT NOT NULL, secret TEXT NOT NULL,
        status TEXT NOT NULL, needed INTEGER NOT NULL DEFAULT 0, over_cap INTEGER NOT NULL DEFAULT 0, requester TEXT, batch TEXT, created INTEGER NOT NULL, run_at INTEGER, finished INTEGER,
        claim TEXT, response TEXT, error TEXT, undo_of TEXT, undone_by TEXT);
      CREATE TABLE IF NOT EXISTS signatures(id INTEGER PRIMARY KEY, request TEXT NOT NULL, kind TEXT NOT NULL, holder TEXT NOT NULL, key TEXT NOT NULL, payload TEXT NOT NULL, response TEXT NOT NULL, at INTEGER NOT NULL, UNIQUE(request, holder));
      CREATE TABLE IF NOT EXISTS usage(facade TEXT NOT NULL, at INTEGER NOT NULL, request TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, type TEXT NOT NULL, alert INTEGER NOT NULL, data TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL, delivered INTEGER NOT NULL DEFAULT 0);
    `);
  }
  all<T = any>(sql: string, ...a: any[]) { return this.db.prepare(sql).all(...a) as T[]; }
  get<T = any>(sql: string, ...a: any[]) { return this.db.prepare(sql).get(...a) as T | undefined; }
  run(sql: string, ...a: any[]) { return this.db.prepare(sql).run(...a); }
  meta(k: string): any { const r = this.get('SELECT v FROM meta WHERE k=?', k); return r ? JSON.parse(r.v) : null; }
  setMeta(k: string, v: unknown) { this.run('INSERT INTO meta VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', k, JSON.stringify(v)); }

  /** Bodies and old values can hold secrets, so they are encrypted at rest and bound to their request. */
  seal(v: unknown, aad: string) {
    const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', this.key, iv).setAAD(Buffer.from(aad));
    const d = Buffer.concat([c.update(JSON.stringify(v), 'utf8'), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), d]).toString('base64');
  }
  open(s: string, aad: string): any {
    const b = Buffer.from(s, 'base64'), d = createDecipheriv('aes-256-gcm', this.key, b.subarray(0, 12)).setAAD(Buffer.from(aad)).setAuthTag(b.subarray(12, 28));
    return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString('utf8'));
  }

  /** A keyed hash. Whoever can write the database but does not have GATE_KEY cannot make one. */
  mac(use: string, v: unknown) { return createHmac('sha256', this.key).update(`${use}\n${canonical(v)}`).digest('hex'); }
  #keyMac(k: string) { return this.mac('key', this.get('SELECT k.id, k.holder, k.pubkey, k.status, h.name, h.roles FROM keys k JOIN holders h ON h.id=k.holder WHERE k.id=?', k) ?? null); }
  /** Call after each rightful change to a key. */
  stampKey(k: string) { this.run('UPDATE keys SET mac=? WHERE id=?', this.#keyMac(k), k); }
  keyIsGenuine(k: string) { const m = this.get('SELECT mac FROM keys WHERE id=?', k)?.mac ?? '', want = this.#keyMac(k); return m.length === want.length && timingSafeEqual(Buffer.from(m), Buffer.from(want)); }

  audit(type: string, data: object, alert = false) {
    const last = this.get('SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1');
    const e = { seq: (last?.seq ?? 0) + 1, at: Date.now(), type, alert, data, prev: last?.hash ?? '' };
    const hash = this.mac('audit', e);
    this.run('INSERT INTO audit(seq,at,type,alert,data,prev,hash) VALUES(?,?,?,?,?,?,?)', e.seq, e.at, type, alert ? 1 : 0, JSON.stringify(data), e.prev, hash);
    this.onAudit({ ...e, hash });
  }
  /** Returns the first broken entry, or null. Cutting off the end shows only against the external copy. */
  verifyAudit(): number | null {
    let prev = '', n = 0;
    for (const r of this.all('SELECT * FROM audit ORDER BY seq')) {
      const e = { seq: r.seq, at: r.at, type: r.type, alert: !!r.alert, data: JSON.parse(r.data), prev };
      if (r.seq !== ++n || r.prev !== prev || r.hash !== this.mac('audit', e)) return r.seq;
      prev = r.hash;
    }
    return null;
  }
}
export type AuditEntry = { seq: number; at: number; type: string; alert: boolean; data: object; prev: string; hash: string };
