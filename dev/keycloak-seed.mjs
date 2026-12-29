import { generateKeyPairSync } from 'node:crypto';
import { writeFileSync } from 'node:fs';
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
// Service account for the facade. It proves itself with a private key, so there is no secret that an administrator could read.
const keyFile = process.env.KEY_FILE ?? 'keycloak-gate.key';
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 3072 });
writeFileSync(keyFile, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
const [old] = await api('GET', '/master/clients?clientId=actiongate'); if (old) await api('DELETE', `/master/clients/${old.id}`);
await api('POST', '/master/clients', { clientId: 'actiongate', serviceAccountsEnabled: true, standardFlowEnabled: false, publicClient: false, clientAuthenticatorType: 'client-jwt',
  attributes: { 'use.jwks.string': 'true', 'jwks.string': JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), use: 'sig', alg: 'RS256', kid: 'gate' }] }), 'token.endpoint.auth.signing.alg': 'RS256' } });
const [client] = await api('GET', '/master/clients?clientId=actiongate');
const sa = await api('GET', `/master/clients/${client.id}/service-account-user`);
await api('POST', `/master/users/${sa.id}/role-mappings/realm`, [await api('GET', '/master/roles/admin')]); // the rights that people should lose
// Keycloak 26.8 checks who a token is meant for, when it is used on the Admin API and when the gate asks about it.
const scope = (await api('GET', '/master/client-scopes')).find(s => s.name === 'kc-admin-api');
if (scope) await api('PUT', `/master/clients/${client.id}/default-client-scopes/${scope.id}`);
for (const name of ['admin-cli', 'security-admin-console']) {
  const [c] = await api('GET', `/master/clients?clientId=${name}`);
  await api('POST', `/master/clients/${c.id}/protocol-mappers/models`, { name: 'actiongate-audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
    config: { 'included.client.audience': 'actiongate', 'access.token.claim': 'true', 'lightweight.claim': 'true', 'introspection.token.claim': 'true' } });
}
console.log(`seeded realm "acme" with 30 users and the "actiongate" client; its key is in ${keyFile}`);
