// The few calls we need from OpenBao (or HashiCorp Vault): shared state with check-and-set, and short-lived logins.
import { randomBytes } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { call } from './net.ts';
import type { Reply, Tls } from './net.ts';

export type BaoConfig = { urls: string[]; tls: Tls; role: string; mount: string };
export class Conflict extends Error {}
export class Unavailable extends Error {}

export class Bao {
  c: BaoConfig; #token = ''; #first = 0;
  constructor(c: BaoConfig) { this.c = c; }

  /** Tries each server until one answers. Elections take some seconds, so it goes round until the deadline. */
  async #any(method: string, path: string, body: unknown, deadline: number, token?: string): Promise<Reply & { retried: boolean }> {
    let why = '', retried = false;
    do {
      for (let i = 0; i < this.c.urls.length; i++) {
        const n = (this.#first + i) % this.c.urls.length;
        try {
          const r = await call(`${this.c.urls[n]}/v1/${path}`, { method, body, tls: this.c.tls, timeout: 2500, headers: token ? { 'x-vault-token': token } : {} });
          // 3xx: a standby points to a leader that it cannot reach itself, so an election is on.
          if (r.status < 500 && !(r.status >= 300 && r.status < 400) && r.status !== 429 && r.status !== 472 && r.status !== 473) { this.#first = n; return { ...r, retried }; }
          why = `HTTP ${r.status} ${r.json?.errors?.[0] ?? ''}`;
        } catch (e: any) { why = e.message; }
        retried = true;
      }
      await sleep(300);
    } while (Date.now() < deadline);
    throw new Unavailable(`OpenBao has no majority or cannot be reached (${why})`);
  }
  async request(method: string, path: string, body?: unknown, patience = 12_000) {
    const deadline = Date.now() + patience;
    for (let again = false; ; again = true) {
      if (!this.#token) {
        const l = await this.#any('POST', 'auth/cert/login', { name: this.c.role }, deadline);
        if (!l.json?.auth?.client_token) throw new Unavailable(`OpenBao refused our certificate (HTTP ${l.status})`);
        this.#token = l.json.auth.client_token;
      }
      const r = await this.#any(method, path, body, deadline, this.#token);
      if (r.status !== 403 || again) return r;
      this.#token = ''; // Expired: sign in once more.
    }
  }

  async get<T = any>(path: string, patience?: number): Promise<{ data: T; version: number } | null> {
    const r = await this.request('GET', `${this.c.mount}/data/${path}`, undefined, patience);
    if (r.status === 404) return null;
    if (r.status !== 200) throw new Unavailable(`OpenBao: HTTP ${r.status}`);
    const { _w, ...data } = r.json.data.data; return { data, version: r.json.data.metadata.version };
  }
  /** Writes only if nobody else has written since `version`; 0 means it must not exist yet. */
  async put(path: string, data: object, version: number): Promise<number> {
    const mark = randomBytes(9).toString('base64url');
    const r = await this.request('POST', `${this.c.mount}/data/${path}`, { options: { cas: version }, data: { ...data, _w: mark } });
    if (r.status === 200) return r.json.data.version;
    if (r.status === 400 && /check-and-set/.test(JSON.stringify(r.json))) {
      // A server may have saved our write and died before it answered. Then the value there is our own.
      if (r.retried) { const now = await this.request('GET', `${this.c.mount}/data/${path}`); if (now.json?.data?.data?._w === mark) return now.json.data.metadata.version; }
      throw new Conflict(path);
    }
    throw new Unavailable(`OpenBao: HTTP ${r.status} ${JSON.stringify(r.json?.errors ?? '')}`);
  }
  async list(path: string): Promise<string[]> { const r = await this.request('LIST', `${this.c.mount}/metadata/${path}`); return r.json?.data?.keys ?? []; }
}
