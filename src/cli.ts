// Run on the gate's own host by an engineer:  npm run invite -- "Ana Ruiz" requester,approver
import { loadConfig } from './config.ts';
import { rolesConflict } from './engine.ts';
import { identity, webhookConfig } from './kubernetes.ts';
import type { Role } from './engine.ts';
import { id, sha256, Store } from './store.ts';

const [cmd, name, roleList] = process.argv.slice(2), cfg = loadConfig(process.env.GATE_CONFIG ?? 'gate.config.json'), s = new Store(cfg.db, process.env.GATE_KEY ?? '');
if (cmd === 'invite' && name) {
  let h = s.get('SELECT * FROM holders WHERE name=?', name);
  if (!h) {
    const roles = (roleList ?? '').split(',').filter(Boolean) as Role[];
    if (!roles.length || roles.some(r => !['requester', 'approver', 'engineer', 'duty'].includes(r))) throw new Error('roles: requester, approver, engineer, duty');
    if (rolesConflict(roles)) throw new Error('One person cannot combine these duties. Only requester and approver go together.');
    h = { id: id() }; s.run('INSERT INTO holders VALUES(?,?,?)', h.id, name, JSON.stringify(roles));
    s.audit('holder-added', { holder: h.id, name, roles }, true);
  } else if (roleList) throw new Error(`${name} exists already. Leave out the roles to add another key.`);
  const token = id(24); s.run('INSERT INTO invites VALUES(?,?,?)', sha256(token), h.id, Date.now() + 3600_000);
  s.audit('invited', { holder: h.id }, true);
  console.log(`${cfg.publicUrl}/#/enrol/${token}\nWorks once, for one hour. Hand it over in person.`);
} else if (cmd === 'revoke' && name) {
  const h = s.get('SELECT * FROM holders WHERE name=?', name); if (!h) throw new Error('no such holder');
  s.run(`UPDATE keys SET status='revoked' WHERE holder=?`, h.id); for (const k of s.all('SELECT id FROM keys WHERE holder=?', h.id)) s.stampKey(k.id); s.audit('keys-revoked', { holder: h.id }, true); console.log(`All keys of ${name} are off.`);
} else if (cmd === 'kube-manifests') { const f = cfg.facades.find(f => f.webhook && (!name || f.name === name)); if (!f) throw new Error('no facade with a webhook'); console.log(JSON.stringify({ apiVersion: 'v1', kind: 'List', items: [...identity(f), webhookConfig(f)] }, null, 2)); }
else if (cmd === 'verify-audit') { const b = s.verifyAudit(); console.log(b === null ? 'audit chain is intact' : `audit chain breaks at entry ${b}`); process.exitCode = b === null ? 0 : 1; }
else { console.log('usage: invite "<name>" [roles] | revoke "<name>" | kube-manifests [facade] | verify-audit'); process.exitCode = 2; }
