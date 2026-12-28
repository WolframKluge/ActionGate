// Added to the console's own pages by the facade. It turns "held" answers into a prompt, waits,
// and hands the console the real answer. It enforces nothing: without it, calls are held just the same.
(() => {
  const real = window.fetch.bind(window), sleep = ms => new Promise(r => setTimeout(r, ms));
  const el = (tag, css, text) => { const e = document.createElement(tag); e.style.cssText = css; if (text) e.textContent = text; return e; };
  let box, list;
  function card(info) {
    if (!box?.isConnected) {
      box = el('div', 'position:fixed;inset:auto 24px 24px auto;z-index:2147483647;width:380px;max-width:calc(100vw - 48px);font:15px/1.45 system-ui,sans-serif;color:#14213d;display:grid;gap:10px');
      box.style.pointerEvents = 'none'; box.setAttribute('role', 'status'); box.id = 'actiongate'; document.body.append(box);
    }
    const c = el('div', 'pointer-events:auto;background:#fff;border:1px solid #b9c2d0;border-left:5px solid #b45309;border-radius:6px;padding:16px 18px;box-shadow:0 8px 28px #0003');
    const h = el('div', 'font-weight:650;margin-bottom:4px', 'This action needs your security key');
    const p = el('div', 'margin-bottom:12px;overflow-wrap:anywhere', info.errorMessage.replace(/^Held by ActionGate: /, '').replace(/ Open http.*$/, ''));
    const a = el('a', 'display:inline-block;background:#14213d;color:#fff;text-decoration:none;padding:8px 14px;border-radius:4px;font-weight:600', 'Review and sign');
    a.href = info.approvalUrl; a.target = '_blank'; a.rel = 'noopener';
    const x = el('button', 'background:none;border:0;color:#14213d;text-decoration:underline;cursor:pointer;margin-left:12px;font:inherit', 'Stop waiting');
    c.append(h, p, a, x); box.append(c);
    let closed = false; x.onclick = () => { closed = true; c.remove(); };
    return { say: (t, m) => { h.textContent = t; if (m) p.textContent = m; }, signed: () => { a.remove(); c.style.pointerEvents = 'none'; c.style.padding = '10px 14px'; p.style.marginBottom = '4px'; x.style.marginLeft = '0'; x.style.pointerEvents = 'auto'; }, close: () => c.remove(), get closed() { return closed; } };
  }
  async function wait(info, held) {
    const c = card(info);
    while (!c.closed) {
      await sleep(700);
      const r = await real(info.statusUrl, { headers: { 'x-actiongate-claim': info.claim } }).catch(() => null);
      if (!r?.ok) continue;
      const s = await r.json();
      if (s.status === 'pending') { c.signed(); c.say(`Waiting for approval: ${s.got} of ${s.needed}`, 'You can leave this page. The action runs once it is approved.'); }
      if (s.status === 'approved' && s.runAt > Date.now() + 5000) { c.signed(); c.say(`Approved. Runs at ${new Date(s.runAt).toLocaleString()}`); }
      if (s.response) { c.close(); const b = Uint8Array.from(atob(s.response.body), x => x.charCodeAt(0)); return new Response([204, 205, 304].includes(s.response.status) ? null : b, { status: s.response.status, headers: s.response.headers }); }
      if (['rejected', 'expired', 'stopped', 'failed', 'unknown'].includes(s.status)) { c.signed(); c.say(`Not completed: ${s.status}`, s.error ?? ''); return held; }
    }
    return held;
  }
  window.fetch = async (...a) => {
    const r = await real(...a);
    return r.headers.has('x-actiongate-request') ? wait(await r.clone().json(), r) : r;
  };
  // Older consoles use XMLHttpRequest. They get their error at once, and the prompt beside it.
  const send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (...a) {
    this.addEventListener('load', () => { if (this.getResponseHeader('x-actiongate-request')) try { wait(JSON.parse(this.responseText)); } catch { /* not text */ } });
    return send.apply(this, a);
  };
})();
