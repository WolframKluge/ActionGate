const $ = s => document.querySelector(s);
const h = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids.flat(Infinity).filter(k => k != null && k !== false)); return e; };
const api = async (path, body) => {
  const r = await fetch(`/api${path}`, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : {});
  const j = await r.json(); if (!r.ok) throw new Error(j.message ?? 'Something went wrong'); return j;
};
const when = t => new Date(t).toLocaleString();
const WORD = { draft: 'Not signed yet', pending: 'Waiting for approval', approved: 'Approved', running: 'Running', done: 'Done', failed: 'Failed', stopped: 'Stopped', unknown: 'Outcome unknown', rejected: 'Rejected', expired: 'Expired' };
let me = null, frozen = null, shown = '', picked = new Set();

async function sign(type, ids = []) {
  const { cid, options } = await api('/sign/begin', { type, ids });
  const cred = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
  await api('/sign/finish', { cid, response: cred.toJSON() });
}
const button = (label, fn, cls = '') => h('button', { type: 'button', className: cls, onclick: async e => {
  const b = e.currentTarget; b.disabled = true; $('#problem')?.remove();
  try { await fn(); shown = ''; await render(); } catch (x) { b.disabled = false; b.after(h('span', { id: 'problem', className: 'err', role: 'alert' }, x.name === 'NotAllowedError' ? 'No key was used. Try again.' : x.message)); }
} }, label);
const put = (key, ...kids) => { if (key === shown) return; shown = key; $('#main').replaceChildren(...kids.flat(Infinity).filter(Boolean)); };
const can = role => me?.roles.includes(role);
const status = r => h('span', { className: `st ${r.status}` }, r.status === 'pending' ? `${r.signers.filter(s => s.kind === 'approve').length} of ${r.needed} approvals` : r.undoneBy ? 'Undone' : WORD[r.status]);

function item(r, pick) {
  return h('div', { className: 'item' },
    pick ? h('input', { type: 'checkbox', checked: picked.has(r.id), ariaLabel: `Select ${r.title}`, onchange: e => { e.target.checked ? picked.add(r.id) : picked.delete(r.id); shown = ''; render(); } }) : h('span'),
    h('div', {}, h('a', { href: `#/r/${r.id}` }, `${r.label}: ${r.title}`), h('small', {}, `${r.facade} · ${when(r.created)}${r.signers[0] ? ` · ${r.signers[0].name}` : ''}`)), status(r));
}
const group = (title, items, pick, empty) => [h('h2', {}, title), h('div', { className: 'list' }, items.length ? items.map(r => item(r, pick)) : h('div', { className: 'empty' }, empty))];

async function home() {
  const s = await api('/state');
  const mine = can('requester') ? s.open.filter(r => r.status === 'draft') : [], toApprove = can('approver') ? s.open.filter(r => r.status === 'pending' && r.requester !== me.id && !r.signers.some(x => x.holder === me.id)) : [];
  const other = s.open.filter(r => r.status !== 'draft' && !toApprove.includes(r)), all = [...mine, ...toApprove].map(r => r.id);
  picked = new Set([...picked].filter(x => all.includes(x)));
  const bulk = (label, type, items) => { const ids = items.map(r => r.id).filter(x => picked.has(x)); return ids.length ? h('div', { className: 'row' }, button(`${label} ${ids.length} with one signature`, () => sign(type, ids))) : null; };
  const selectAll = items => items.length > 1 ? h('div', { className: 'row' }, h('button', { type: 'button', className: 'quiet', onclick: () => { items.forEach(r => picked.add(r.id)); shown = ''; render(); } }, `Select all ${items.length}`)) : null;
  put(JSON.stringify([s, [...picked], frozen]),
    h('h1', {}, 'Critical actions'),
    h('p', { className: 'soft' }, s.usage.map(u => `${u.facade}: ${u.hour} of ${s.caps.hour} this hour, ${u.day} of ${s.caps.day} today`).join(' · ')),
    can('approver') && [group('Waiting for your approval', toApprove, true, 'Nothing waits for you.'), selectAll(toApprove), bulk('Approve', 'approve', toApprove)],
    can('requester') && [group('Held, not signed yet', mine, true, 'When a critical call reaches a facade, it appears here.'), selectAll(mine), bulk('Request', 'request', mine)],
    other.length > 0 && group('In progress', other, false, ''), group('Finished', s.past, false, 'Nothing has run yet.'));
}

// Turns nested objects into "metadata.name" rows. Lists stay whole.
const flat = (o, at = '', out = {}) => { for (const [k, v] of Object.entries(o ?? {})) v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length ? flat(v, `${at}${k}.`, out) : out[at + k] = v; return out; };
const j2 = v => typeof v === 'object' ? JSON.stringify(v) : String(v);
const NOISE = /^metadata\.(managedFields|resourceVersion|generation|creationTimestamp|uid)$|^status\./;
function facts(r) {
  const out = [];
  const obj = Object.values(r.before ?? {}).find(v => v && typeof v === 'object' && !Array.isArray(v));
  if (r.method === 'DELETE') out.push(h('h2', {}, 'What changes'), h('p', { className: 'err' }, 'This removes something. Below is what is there now.'));
  if (r.body && Object.keys(r.body).length + (r.method !== 'DELETE') && typeof r.body === 'object' && !Array.isArray(r.body)) {
    const j = v => typeof v === 'string' ? v : v === undefined ? '(empty)' : JSON.stringify(v), base = r.method === 'POST' ? {} : flat(obj), now = flat(r.body);
    const ch = [...Object.keys(now), ...(r.replaces ? Object.keys(base).filter(k => !(k in now)) : [])].filter(k => !NOISE.test(k) && JSON.stringify(now[k]) !== JSON.stringify(base[k]) && !(base[k] === undefined && ['{}', '[]', 'null'].includes(JSON.stringify(now[k]))));
    out.push(h('h2', {}, 'What changes'), h('table', {}, ch.length ? ch.map(k => h('tr', {}, h('th', {}, k), h('td', {}, j(base[k])), h('td', {}, k in now ? j(now[k]) : '(removed)'))) : h('tr', {}, h('td', {}, 'No field changes.'))));
  } else if (r.body) out.push(h('h2', {}, 'What is sent'), h('pre', {}, typeof r.body === 'string' ? r.body : JSON.stringify(r.body, null, 2)));
  if (obj) out.push(h('h2', {}, 'What it is now'), h('table', {}, Object.entries(flat(obj)).filter(([k, v]) => v !== null && !NOISE.test(k) && !(typeof v === 'object' && !Object.keys(v).length)).map(([k, v]) => h('tr', {}, h('th', {}, k), h('td', {}, j2(v)))),
    Object.entries(r.before).filter(([, v]) => Array.isArray(v)).map(([k, v]) => h('tr', {}, h('th', {}, k), h('td', {}, v.map(x => x?.path ?? x?.name ?? JSON.stringify(x)).join(', ') || 'none')))));
  return out;
}
async function detail(id) {
  const r = await api(`/requests/${id}`), mine = r.requester === me.id, signed = r.signers.some(s => s.holder === me.id);
  const line = r.status === 'draft' ? 'Did you send this yourself, just now? If not, do not sign it: somebody may be trying to use your key.'
    : r.status === 'pending' ? `${r.overCap ? 'This passes the cap, so it needs more approvals. ' : ''}${mine ? 'Somebody else has to approve it.' : signed ? 'You have approved it. Somebody else has to approve it too.' : 'Read what changes before you approve.'}`
    : r.status === 'approved' && r.runAt > Date.now() ? `Runs at ${when(r.runAt)}. Anyone can freeze it until then.` : r.error ?? '';
  put(JSON.stringify([r, frozen]), h('p', { className: 'soft' }, `On ${r.facade}. Sent by ${r.sentBy}.`), h('h1', {}, `${r.label}: ${r.title}`), h('p', {}, status(r)), line && h('p', {}, line),
    h('div', { className: 'row' },
      r.status === 'draft' && can('requester') && button('Sign with your key', () => sign('request', [id])),
      r.status === 'pending' && can('approver') && !mine && !signed && button('Approve with your key', () => sign('approve', [id])),
      ['pending', 'approved'].includes(r.status) && can('approver') && button(mine ? 'Withdraw' : 'Reject', () => sign('reject', [id]), 'quiet'),
      r.undoable && can('requester') && button('Undo this', async () => { location.hash = `#/r/${(await api(`/requests/${id}/undo`, {})).id}`; }, 'quiet')),
    r.undoOf && h('p', {}, 'This undoes ', h('a', { href: `#/r/${r.undoOf}` }, 'an earlier action'), '.'),
    facts(r), r.signers.length > 0 && [h('h2', {}, 'Signatures'), h('table', {}, r.signers.map(s => h('tr', {}, h('th', {}, s.kind === 'request' ? 'Requested by' : 'Approved by'), h('td', {}, `${s.name}, ${when(s.at)}`))))],
    h('h2', {}, 'Exact call'), h('pre', {}, `${r.method} ${r.url}`), h('details', {}, h('summary', {}, 'Full details'), h('pre', {}, JSON.stringify(r, null, 2))));
}
async function people() {
  const { holders, proposals } = await api('/people');
  // With separate checkers, two approvers sign for a new key and the checkers keep the count.
  const waiting = proposals?.length ? [h('h2', {}, 'Keys waiting for two approvers'), h('table', {}, proposals.map(p => h('tr', {}, h('th', {}, p.name), h('td', {}, p.roles.join(', ')), h('td', {}, `code ${p.code.slice(0, 16)}, ${p.signed.length} of 2`),
    h('td', {}, can('approver') && [p.id !== me.id && !p.signed.includes(me.id) && button('Confirm', () => sign('confirm-key', [p.code]), 'quiet'), button('Refuse', () => sign('refuse-key', [p.code]), 'quiet')]))))] : [];
  put(JSON.stringify([holders, proposals]), h('h1', {}, 'People and keys'), h('p', { className: 'soft' }, proposals ? 'A new key works once two approvers have signed for it. Compare the code with the person, in person.' : 'A new key works once two engineers have confirmed it. Check in person whose key it is.'), waiting,
    h('table', {}, holders.map(p => h('tr', {}, h('th', {}, p.name), h('td', {}, p.roles.join(', ')), h('td', {}, p.keys.length ? p.keys.map(k => h('div', {}, `${k.id.slice(0, 8)} ${k.status} `, !proposals && k.status === 'pending' && can('engineer') && p.id !== me.id && !k.confirms.includes(me.id) && button('Confirm', () => sign('confirm-key', [k.id]), 'quiet'))) : 'no key yet')))));
}
async function audit() {
  const a = await api('/audit');
  put(JSON.stringify(a.entries[0]), h('h1', {}, 'Record'), h('p', { className: a.broken ? 'err' : 'soft' }, a.broken ? `The record was changed at entry ${a.broken}.` : 'The chain of entries is intact.'),
    h('table', {}, a.entries.map(e => h('tr', { className: e.alert ? 'alert' : '' }, h('td', {}, when(e.at)), h('th', {}, e.type), h('td', { className: 'soft' }, JSON.stringify(e.data))))));
}
function enrol(token) {
  put(`enrol${token}`, h('h1', {}, 'Register your security key'), h('p', {}, 'You will use this key to sign critical actions. Register a second one too, and keep it somewhere safe.'),
    h('div', { className: 'row' }, button('Register this key', async () => {
      const { options } = await api('/enrol/begin', { token });
      const c = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
      const r = await api('/enrol/finish', { token, response: c.toJSON() });
      $('#main').replaceChildren(h('h1', {}, r.status === 'active' ? 'Your key is ready' : 'Your key has to be confirmed before it works'), r.code ? h('p', {}, `Show this code to the people who confirm you: ${r.code.slice(0, 16)}`) : '', h('div', { className: 'row' }, h('a', { className: 'btn', href: '#/' }, 'Continue'))); throw new Error('');
    })));
}
async function render() {
  const [, page, arg] = location.hash.split('/');
  ({ me, frozen } = await api('/me'));
  $('#nav').replaceChildren(...(me ? [['', 'Actions'], ['people', 'People'], ['audit', 'Record']].map(([p, t]) => h('a', { href: `#/${p}`, className: (page || '') === p ? 'on' : '' }, t)) : []));
  if ($('#who').dataset.k !== `${me?.id}${!!frozen}`) { $('#who').dataset.k = `${me?.id}${!!frozen}`; $('#who').replaceChildren(...(me ? [h('span', {}, me.name), !frozen && button('Freeze everything', () => sign('freeze'), 'stop')].filter(Boolean) : [])); }
  const z = JSON.stringify([frozen, me?.id]);
  if ($('#banner').dataset.k !== z) { $('#banner').dataset.k = z; $('#banner').replaceChildren(...(frozen ? [`Critical actions are frozen since ${when(frozen.at)}. ${2 - frozen.lifts.length} more ${frozen.lifts.length ? 'person has' : 'people have'} to lift it.`, me && me.id !== frozen.by && !frozen.lifts.includes(me.id) ? button('Lift the freeze', () => sign('unfreeze')) : ''] : [])); }
  if (page === 'enrol') return enrol(arg);
  if (!me) return put('login', h('h1', {}, 'Sign in'), h('p', {}, page === 'r' ? 'A critical action is being held. Sign in to see it.' : 'See and sign critical actions.'), h('div', { className: 'row' }, button('Sign in with your key', () => sign('login'))));
  return page === 'r' ? detail(arg) : page === 'people' ? people() : page === 'audit' ? audit() : home();
}
const safe = () => render().catch(x => { shown = ''; $('#main').replaceChildren(h('p', { className: 'err' }, x.message)); });
addEventListener('hashchange', () => { shown = ''; safe(); }); safe(); setInterval(() => { if (!document.hidden) safe(); }, 2000);
