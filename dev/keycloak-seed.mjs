// Creates a demo realm, 30 users, a group, and the facade's own service account. Development only.
const KC = process.env.KC_URL ?? 'http://127.0.0.1:8080';
const form = o => ({ method: 'POST', body: new URLSearchParams(o) });
const { access_token } = await (await fetch(`${KC}/realms/master/protocol/openid-connect/token`,
  form({ grant_type: 'password', client_id: 'admin-cli', username: 'admin', password: 'admin' }))).json();
const api = async (method, path, body) => {
  const r = await fetch(`${KC}/admin/realms${path}`, { method, headers: { authorization: `Bearer ${access_token}`, 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
  if (!r.ok && r.status !== 409) throw new Error(`${method} ${path}: ${r.status} ${await r.text()}`);
  const t = await r.text(); return t ? JSON.parse(t) : null;
};
await api('DELETE', '/acme').catch(() => {});
await api('POST', '', { realm: 'acme', enabled: true, groups: [{ name: 'finance' }, { name: 'domain-admins' }],
  users: Array.from({ length: 30 }, (_, i) => ({ username: `user${String(i + 1).padStart(2, '0')}`, firstName: 'User', lastName: `Number ${i + 1}`,
    email: `user${i + 1}@acme.test`, enabled: true, groups: ['/finance'] })) });
// Service account that only the facade knows. It gets the rights that people should lose.
await api('POST', '/master/clients', { clientId: 'actiongate', secret: 'dev-only-secret', serviceAccountsEnabled: true, standardFlowEnabled: false, publicClient: false });
const [client] = await api('GET', '/master/clients?clientId=actiongate');
const sa = await api('GET', `/master/clients/${client.id}/service-account-user`);
await api('POST', `/master/users/${sa.id}/role-mappings/realm`, [await api('GET', '/master/roles/admin')]);
console.log('seeded realm "acme" with 30 users and the "actiongate" client');
