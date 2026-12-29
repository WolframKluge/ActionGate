import { loadConfig } from './config.ts';
import { Engine } from './engine.ts';
import { guard, watchWebhook, webhookServer } from './kubernetes.ts';
import { facadeServer, forwarder, gateServer } from './server.ts';
import { Store } from './store.ts';

const cfg = loadConfig(process.env.GATE_CONFIG ?? 'gate.config.json');
const engine = new Engine(cfg, new Store(cfg.db, process.env.GATE_KEY ?? ''));
gateServer(engine).listen(cfg.listen, cfg.host ?? '127.0.0.1', () => console.log(`approval console  ${cfg.publicUrl}`));
for (const f of cfg.facades) if (f.webhook && !cfg.checkers) {
  webhookServer(engine, f).listen(f.webhook.listen, f.webhook.host ?? '127.0.0.1', () => console.log(`webhook ${f.name}  :${f.webhook!.listen} (${f.webhook!.mode})`));
  const g = guard(engine, f), watch = async () => { await g(); setTimeout(watch, 10_000); }; watch(); watchWebhook(engine, f, g);
}
for (const f of cfg.facades) facadeServer(engine, f).listen(f.listen, f.host ?? '127.0.0.1', () => console.log(`facade ${f.name}  :${f.listen} -> ${f.upstream}`));
const forward = forwarder(engine);
const loop = async () => { try { await engine.tick(); await forward(); } catch (e) { console.error(e); } setTimeout(loop, 300); };
loop();
if (cfg.checkers) { const s = async () => { await engine.sync().catch(() => {}); setTimeout(s, 3000); }; s(); }
