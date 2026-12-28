// Needs: a seeded Keycloak on 127.0.0.1:8080 (see dev/), and Playwright. Drives Keycloak's own console through the facade.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
const { chromium } = createRequire(import.meta.url)('playwright') as any;

const dir = mkdtempSync(join(tmpdir(), 'ag-')), shots = process.env.SHOTS, G = 'http://localhost:4100', K = 'http://localhost:4000';
let bump = 0; // Each tab holds a copy of the key, and the gate refuses a copy whose counter lags.
const env = { ...process.env, GATE_CONFIG: join(dir, 'c.json'), GATE_KEY: 'cd'.repeat(32), KEYCLOAK_GATE_SECRET: 'dev-only-secret', NODE_NO_WARNINGS: '1' };
writeFileSync(env.GATE_CONFIG, JSON.stringify({ ...JSON.parse(readFileSync('gate.config.example.json', 'utf8')), db: join(dir, 'g.db') }));

test('Keycloak console behind the facade', { timeout: 110_000 }, async t => {
  execFileSync('node', ['dev/keycloak-seed.mjs']);
  const srv = spawn('node', ['src/main.ts'], { env, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise(r => srv.stdout.once('data', r)); await new Promise(r => setTimeout(r, 300));
  const browser = await chromium.launch(); t.after(async () => { await browser.close(); srv.kill(); });
  const person = async (name: string, roles: string) => {
    const link = execFileSync('node', ['src/cli.ts', 'invite', name, roles], { env }).toString().split('\n')[0];
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 2 }); ctx.setDefaultTimeout(8000);
    const key = async (page: any) => { const c = await ctx.newCDPSession(page); await c.send('WebAuthn.enable'); return { c, a: (await c.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true } })).authenticatorId }; };
    const page = await ctx.newPage(), { c, a } = await key(page);
    await page.goto(link); await page.click('text=Register this key'); await page.waitForSelector('text=Your key is ready');
    await page.click('text=Continue'); await page.click('main >> text=Sign in with your key'); await page.waitForSelector('h1:has-text("Critical actions")');
    return { ctx, page, async tabKey(p: any) { const n = await key(p); for (const x of (await c.send('WebAuthn.getCredentials', { authenticatorId: a })).credentials) await n.c.send('WebAuthn.addCredential', { authenticatorId: n.a, credential: { ...x, signCount: x.signCount + (bump += 100) } }); } };
  };
  const ana = await person('Ana', 'requester,approver'), ben = await person('Ben', 'requester,approver');
  const token = async () => (await (await fetch(`${K}/realms/master/protocol/openid-connect/token`, { method: 'POST', body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: 'admin', password: 'admin' }) })).json() as any).access_token;
  const admin = async (path: string) => { const tok = await token(); return (await fetch(`${K}/admin/realms/acme${path}`, { headers: { authorization: `Bearer ${tok}` } })).json() as any; };
  const [u] = await admin('/users?username=user07&exact=true');

  const errors: string[] = []; for (const p of [ana.page, ben.page]) p.on('pageerror', (e: any) => errors.push(e.message));
  const kc = await ana.ctx.newPage(); const held: string[] = []; kc.on('response', (r: any) => { if (r.headers()['x-actiongate-request']) held.push(`${r.request().method()} ${new URL(r.url()).pathname}`); });
  await kc.goto(`${K}/admin/master/console/#/acme/users`); await kc.fill('#username', 'admin'); await kc.fill('#password', 'admin'); await kc.click('#kc-login');
  await kc.waitForSelector('text=user07'); assert.deepEqual(held, [], 'ordinary browsing holds nothing');

  await t.test('disable a user: own key only', async () => {
    await kc.goto(`${K}/admin/master/console/#/acme/users/${u.id}/settings`); await kc.waitForSelector('text=Enabled');
    await kc.locator('label:has(#user-profile-actions-switch), label[for*=switch], .pf-v5-c-switch').first().click();
    const ok = kc.locator('.pf-v5-c-modal-box button:has-text("Disable"), [data-testid=confirm]'); await ok.first().click({ timeout: 4000 });
    await kc.waitForSelector('#actiongate'); assert.equal((await admin(`/users/${u.id}`)).enabled, true, 'nothing happened yet');
    if (shots) await kc.screenshot({ path: `${shots}/1-keycloak-held.png` });
    const [tab] = await Promise.all([ana.ctx.waitForEvent('page'), kc.click('#actiongate >> text=Review and sign')]); await ana.tabKey(tab);
    await tab.waitForSelector('text=Sign with your key'); if (shots) await tab.screenshot({ path: `${shots}/2-review.png` });
    await tab.click('text=Sign with your key'); await tab.waitForSelector('.st.done, .st.pending'); assert.equal(await tab.locator('.st').first().textContent(), 'Done');
    await kc.waitForSelector('#actiongate > div', { state: 'detached' }); assert.equal((await admin(`/users/${u.id}`)).enabled, false); await tab.close();
  });
  await t.test('delete a user: second person, then undo with the same id and groups', async () => {
    await kc.goto(`${K}/admin/master/console/#/acme/users`); const [v] = await admin('/users?username=user08&exact=true');
    const row = kc.locator('tr:has-text("user08")'); await row.locator('button').last().click(); await kc.click('[role=menuitem]:has-text("Delete")'); await kc.click('[data-testid=confirm]');
    await kc.waitForSelector('#actiongate');
    const [tab] = await Promise.all([ana.ctx.waitForEvent('page'), kc.click('#actiongate >> text=Review and sign')]); await ana.tabKey(tab);
    await tab.click('text=Sign with your key'); await tab.waitForSelector('text=0 of 1 approvals'); assert.equal((await admin(`/users/${v.id}`)).username, 'user08');
    await ben.page.click('a:has-text("user08")'); await ben.page.waitForSelector('text=Approve with your key'); if (shots) await ben.page.screenshot({ path: `${shots}/3-approve.png` });
    await ben.page.click('text=Approve with your key'); await ben.page.waitForSelector('.st.done');
    await kc.waitForSelector('text=The user has been deleted'); assert.equal((await admin('/users?username=user08&exact=true')).length, 0);
    await tab.waitForSelector('text=Undo this'); await tab.click('text=Undo this'); await tab.click('text=Sign with your key'); await tab.waitForSelector('text=0 of 1 approvals');
    await ben.page.goto(tab.url()); await ben.page.click('text=Approve with your key'); await ben.page.waitForSelector('.st.done');
    const [back] = await admin('/users?username=user08&exact=true'); assert.equal(back.id, v.id); assert.equal((await admin(`/users/${v.id}/groups`))[0].path, '/finance'); await tab.close();
  });
  await t.test('freeze', async () => {
    await ben.page.click('text=Freeze everything'); await ben.page.waitForSelector('text=Critical actions are frozen'); await ben.page.goto(`${G}/#/`); if (shots) await ben.page.screenshot({ path: `${shots}/4-frozen.png` });
    const r = await fetch(`${K}/admin/realms/acme`, { method: 'DELETE' }); assert.equal(r.status, 401, 'strangers learn nothing'); const r2 = await fetch(`${K}/admin/realms/acme`, { method: 'DELETE', headers: { authorization: `Bearer ${await token()}` } }); assert.equal(r2.status, 423); assert.equal((await admin('/users/count')), 30);
  });
  assert.deepEqual(errors, []); if (shots) { await ben.page.click('text=Record'); await ben.page.waitForSelector('text=intact'); }
});
