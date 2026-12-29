// Starts the checker, or manages its approvers from the checker's own console:
//   checker | checker proposals | checker approvers | checker revoke "Name" | checker verify-record < record.jsonl
import https from 'node:https';
import { readFileSync } from 'node:fs';
import { Refused, sha256 } from './action.ts';
import { Unavailable } from './bao.ts';
import { Checker } from './checker.ts';
import { canonical } from './rules.ts';
import { loadConfig } from './config.ts';
import { guard, watchWebhook, webhookServer } from './kubernetes.ts';

const cfg = loadConfig(process.env.CHECKER_CONFIG ?? '/etc/actiongate/checker.json'), own = cfg.checkerNode!, c = new Checker(cfg, own.name, own.lockStaleMs);
const [cmd, arg] = process.argv.slice(2);
if (cmd === 'proposals') for (const p of await c.waiting()) console.log(`${p.code}  ${p.name}  ${p.roles.join(',')}  ${p.signed.length}/2 signatures`);
else if (cmd === 'verify-record') {
  // Lines from the journal or the collector. Every run of a checker is its own chain, starting at 1.
  const runs = new Map<string, { seq: number; hash: string }>(); let bad = 0;
  for (const line of readFileSync(0, 'utf8').split('\n')) {
    let j: any; try { j = JSON.parse(line.slice(line.indexOf('{'))); } catch { continue; }
    if (!j.run) continue;
    const { hash, ...body } = j, last = runs.get(j.run) ?? { seq: 0, hash: '' };
    if (j.seq !== last.seq + 1 || j.prev !== last.hash || sha256(canonical(body)) !== hash) { bad++; console.log(`broken at ${j.node} ${j.at}, line ${j.seq} of run ${j.run}`); }
    runs.set(j.run, { seq: j.seq, hash });
  }
  console.log(bad ? `${bad} break(s) in the record` : `${runs.size} chain(s), unbroken`); process.exitCode = bad ? 1 : 0;
}
else if (cmd === 'approvers') for (const a of await c.approvers()) console.log(`${a.name}  ${a.roles.join(',')}  ${a.keys.length} key(s)`);
else if (cmd === 'revoke') { await c.revoke(arg); console.log(`${arg} is removed`); }
else if (cmd) { console.error('usage: proposals | approvers | revoke "Name" | verify-record'); process.exitCode = 2; }
else {
  const tls = { cert: readFileSync(own.tls.cert), key: readFileSync(own.tls.key) };
  // Only a front with a certificate from our own authority, and with the right name in it, gets an answer.
  https.createServer({ ...tls, ca: readFileSync(own.tls.ca), requestCert: true, rejectUnauthorized: true, minVersion: 'TLSv1.3' }, async (req, res) => {
    const say = (status: number, body: unknown) => res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body));
    try {
      const cn = (req.socket as any).getPeerCertificate()?.subject?.CN; if (!own.fronts.includes(cn)) throw new Refused('unknown front');
      const parts: Buffer[] = []; let n = 0; for await (const x of req) { n += x.length; if (n > 1_000_000) throw new Refused('too large', 413); parts.push(x); }
      const b = parts.length ? JSON.parse(Buffer.concat(parts).toString()) : {}, route = `${req.method} ${req.url}`;
      if (route === 'GET /status') return say(200, await c.status());
      if (route === 'POST /run') return say(200, await c.run(b));
      if (route === 'POST /freeze') return say(200, (await c.freeze(b), {}));
      if (route === 'POST /unfreeze') return say(200, (await c.unfreeze(b), {}));
      if (route === 'POST /propose') return say(200, (await c.propose(b), {}));
      if (route === 'POST /confirm-key') return say(200, await c.confirm(b));
      if (route === 'POST /refuse-key') return say(200, (await c.refuse(b), {}));
      if (route === 'POST /removal') return say(200, await c.removal(String(b.facade), String(b.who)));
      if (route === 'POST /dry-run') return say(200, await c.dryRun(b.facade, b.method, b.url, b.type, Buffer.from(b.raw, 'base64')));
      throw new Refused('not found', 404);
    } catch (x: any) {
      const status = x instanceof Refused ? x.status : x instanceof Unavailable ? 503 : 500; if (status === 500) console.error(x);
      if (status !== 503) c.audit('refused', { url: req.url, error: x.message }, true); say(status, { error: status === 500 ? 'internal error' : x.message });
    }
  }).listen(own.listen, own.host ?? '127.0.0.1', () => c.audit('started', { listen: own.listen }));
  const every = (ms: number, f: () => Promise<unknown>) => { const go = async () => { try { await f(); } catch (e: any) { if (!(e instanceof Unavailable)) console.error(e.message); } setTimeout(go, ms); }; go(); };
  every(Math.min(5000, c.stale / 2), () => c.recover());
  every(Math.min(60_000, c.stale), () => c.compare());
  every(5000, () => c.flush());
  for (const f of cfg.facades) if (f.webhook) {
    const seen = new Map<string, unknown>(), host = { own: c.own.bind(c), running: () => c.running(), s: { meta: (k: string) => seen.get(k), setMeta: (k: string, v: unknown) => { seen.set(k, v); }, audit: c.audit.bind(c) } };
    webhookServer(host, f).listen(f.webhook.listen, f.webhook.host ?? '127.0.0.1'); const g = guard(host, f); every(10_000, g); watchWebhook(host, f, g);
  }
}
if (cmd) await c.flush();
