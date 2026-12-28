import https from 'node:https';
import { readFileSync } from 'node:fs';

export type Tls = { ca: string; cert: string; key: string };
export type Reply = { status: number; json: any };
/** One HTTPS call that shows our own certificate. Files are read each time, so renewed certificates are picked up. */
export function call(url: string, o: { method?: string; body?: unknown; headers?: Record<string, string>; tls: Tls; timeout?: number }): Promise<Reply> {
  return new Promise((ok, no) => {
    const text = o.body === undefined ? undefined : JSON.stringify(o.body);
    const q = https.request(url, { method: o.method ?? 'GET', agent: false, ca: readFileSync(o.tls.ca), cert: readFileSync(o.tls.cert), key: readFileSync(o.tls.key), signal: AbortSignal.timeout(o.timeout ?? 4000),
      headers: { ...o.headers, ...(text !== undefined && { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(text)) }) } }, r => {
      const parts: Buffer[] = []; r.on('data', c => parts.push(c)); r.on('error', no);
      r.on('end', () => { const t = Buffer.concat(parts).toString(); let json: any = null; try { json = t ? JSON.parse(t) : null; } catch { /* not JSON */ } ok({ status: r.statusCode!, json }); });
    });
    q.on('error', no); q.end(text);
  });
}
