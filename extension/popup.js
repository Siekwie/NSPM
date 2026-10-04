// NSPM popup: search, fill, generate — and the site's remembered choices, visible at a glance.

const app = document.getElementById('app');
const isWindow = new URLSearchParams(location.search).has('window');
if (isWindow) document.body.classList.add('window');

function bg(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (res) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      if (res?.error) return reject(Object.assign(new Error(res.error), { code: res.code }));
      resolve(res?.result);
    });
  });
}
const rpc = (method, params) => bg({ type: 'rpc', method, params });

// --- tiny DOM helpers --------------------------------------------------------------------------

function h(tag, props = {}, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') n.className = v;
    else if (k === 'style') for (const [p, val] of Object.entries(v)) n.style.setProperty(p, val);
    else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
    else if (k === 'value') n.value = v;
    else n.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return n;
}
const PATHS = {
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM21 21l-4.3-4.3',
  copy: 'M9 9h10v10H9zM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1',
  user: 'M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0',
  lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5z',
  unlock: 'M7 11V8a5 5 0 0 1 9.5-2M5 11h14v10H5z',
  refresh: 'M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7',
  external: 'M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5',
  key: 'M15 7a4 4 0 1 1-3.9 4.9L4 19v2h3v-2h2v-2h2l1.1-1.1A4 4 0 0 1 15 7z',
  note: 'M6 3h9l5 5v13H6zM14 3v6h6',
  clock: 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',
  plus: 'M12 5v14M5 12h14',
};
function icon(name) {
  const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  s.setAttribute('fill', 'none');
  s.setAttribute('stroke', 'currentColor');
  s.setAttribute('stroke-width', '2');
  s.setAttribute('stroke-linecap', 'round');
  s.setAttribute('stroke-linejoin', 'round');
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', PATHS[name]);
  s.append(p);
  return s;
}
function hue(s) {
  let x = 0;
  for (const ch of String(s || '?')) x = (x * 31 + ch.charCodeAt(0)) % 360;
  return `hsl(${x} 62% 52%)`;
}
function avatar(e) {
  const label = e.host || e.title || '?';
  const a = h('div', { class: 'av', style: { background: hue(label) } });
  if (e.type === 'apikey') a.append(icon('key'));
  else if (e.type === 'note') a.append(icon('note'));
  else a.textContent = label[0].toUpperCase();
  return a;
}
function colorize(pw) {
  return [...pw].map((c) => (/\d/.test(c) ? h('span', { class: 'd' }, c) : /[^\p{L}]/u.test(c) ? h('span', { class: 'x' }, c) : c));
}

let toastTimer;
function toast(text, err = false) {
  const t = document.getElementById('toast');
  t.textContent = text;
  t.className = 'toast' + (err ? ' err' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 2600);
}

async function copy(text, label) {
  await navigator.clipboard.writeText(text);
  // The popup closes right away, so the background worker clears the clipboard later.
  const r = await bg({ type: 'clear-clipboard-later' }).catch(() => null);
  toast(r?.seconds ? `${label} copied · clears in ${r.seconds}s` : `${label} copied`);
}

// --- state -------------------------------------------------------------------------------------

const S = { tab: null, site: null, results: [], sel: 0, gen: null };

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab;
}

// --- screens -----------------------------------------------------------------------------------

function logo() {
  return h('div', { class: 'logo' }, h('img', { src: 'icons/icon-48.png', alt: '' }), 'NSPM');
}

function showNoHost(msg) {
  app.replaceChildren(
    h('div', { class: 'gate' }, logo(), h('h1', {}, 'Connect the NSPM app'), h('p', {}, 'The extension talks to NSPM on this computer. Install it once:'),
      h('p', {}, h('code', {}, 'npm i -g nspm'), ' then ', h('code', {}, 'nspm browser install')),
      h('p', {}, 'Restart the browser afterwards.'),
      h('p', { class: 'err' }, msg || ''),
      h('button', { class: 'btn', onclick: () => location.reload() }, 'Try again')),
  );
}

function showUnlock(initialized) {
  if (!initialized) {
    return app.replaceChildren(h('div', { class: 'gate' }, logo(), h('h1', {}, 'Create your vault'), h('p', {}, 'Pick a master password — it encrypts everything, on this device only.'), h('button', { class: 'btn primary block', onclick: openVault }, 'Get started')));
  }
  const pw = h('input', { type: 'password', placeholder: 'Master password', autofocus: true });
  const err = h('div', { class: 'err' });
  const btn = h('button', { class: 'btn primary block', type: 'submit' }, 'Unlock');
  const form = h('form', { class: 'gate', onsubmit: async (e) => {
    e.preventDefault();
    btn.disabled = true;
    btn.textContent = 'Unlocking…';
    try {
      await rpc('vault.unlock', { password: pw.value });
      await main();
    } catch (ex) {
      err.textContent = ex.message;
      pw.select();
      btn.disabled = false;
      btn.textContent = 'Unlock';
    }
  } }, h('div', { class: 'gatehead' }, logo(), h('span', { class: 'lockstate static' }, icon('lock'), 'Locked')), h('p', {}, 'Unlock to fill and save passwords.'), pw, err, btn);
  app.replaceChildren(form);
  pw.focus();
}

async function openVault() {
  try {
    const { url } = await rpc('ui.session');
    await chrome.tabs.create({ url });
    window.close();
  } catch (e) {
    toast(e.message, true);
  }
}

// --- main view ---------------------------------------------------------------------------------

const MODES = { ask: 'Ask', auto: 'Auto', manual: 'Manual' };
const ACTIONS = { autofill: 'Fill', save: 'Save', generate: 'Generate' };

function ruleChip(action, policy) {
  const sel = h('select', { title: `What NSPM does on ${S.site.site}`, onchange: async (e) => {
    const mode = e.target.value;
    await rpc('policy.set', { site: S.site.site, action, mode: mode === 'default' ? null : mode });
    toast(mode === 'default' ? `Using your default for ${ACTIONS[action].toLowerCase()}` : `${ACTIONS[action]}: ${MODES[mode]} on ${S.site.site}`);
    await loadSite();
    renderSite();
  } }, h('option', { value: 'default' }, `Default`), Object.entries(MODES).map(([v, l]) => h('option', { value: v }, l)));
  sel.value = policy.remembered ? policy.mode : 'default';
  if (!policy.remembered) sel.options[0].textContent = `${MODES[policy.mode]} (default)`;
  return h('span', { class: 'rule' + (policy.remembered ? ' remembered' : '') }, ACTIONS[action], sel);
}

async function loadSite() {
  S.site = null;
  if (!S.tab?.url || !/^https?:/.test(S.tab.url)) return;
  S.site = await rpc('site.state', { url: S.tab.url }).catch(() => null);
}

const siteBox = h('div');
const addBox = h('div');
const pendingBox = h('div');
const resultsBox = h('div');
const genBox = h('div', { class: 'sec' });

function renderSite() {
  siteBox.replaceChildren();
  if (!S.site) {
    // chrome://, the new tab page, PDFs, …: nothing to fill here, say so instead of showing nothing.
    if (S.tab) siteBox.append(h('div', { class: 'sec' }, h('div', { class: 'empty' }, 'Not a web page — nothing to fill here. Search the vault or copy a new password.')));
    return;
  }
  const logins = S.site.logins || [];
  siteBox.append(
    h('div', { class: 'sec' },
      h('h2', {}, 'This site ', h('span', { class: 'site' }, S.site.site)),
      logins.length ? logins.map((l) => entryRow(l, true)) : h('div', { class: 'empty' }, 'No saved login here yet. Log in and NSPM offers to save it.'),
      h('div', { class: 'rules' }, Object.keys(ACTIONS).map((a) => ruleChip(a, S.site.policies[a])))),
  );
}

async function renderPending() {
  pendingBox.replaceChildren();
  if (!S.tab) return;
  const p = await bg({ type: 'pending', tabId: S.tab.id }).catch(() => null);
  if (!p) return;
  const remember = h('input', { type: 'checkbox' });
  const decide = async (decision) => {
    const r = await bg({ type: 'pending-decision', tabId: S.tab.id, decision, remember: remember.checked });
    toast(decision === 'save' && r?.ok ? (p.status === 'update' ? 'Password updated' : 'Login saved') : 'Dismissed');
    await loadSite();
    renderSite();
    renderPending();
  };
  pendingBox.append(
    h('div', { class: 'sec pending' },
      h('div', {}, p.status === 'update' ? `Update the password for ${p.username || p.title}?` : `Save the login you just used${p.username ? ` (${p.username})` : ''}?`),
      h('div', { class: 'row' }, h('label', {}, remember, `Remember for ${p.site}`), h('button', { class: 'btn', onclick: () => decide('dismiss') }, 'Not now'), h('button', { class: 'btn primary', onclick: () => decide('save') }, p.status === 'update' ? 'Update' : 'Save'))),
  );
}

function entryRow(e, onSite = false, selected = false) {
  const actions = [];
  if (onSite && e.type === 'login') actions.push(h('button', { class: 'btn primary', onclick: () => fill(e) }, 'Fill'));
  if (e.type === 'login' && e.username) actions.push(h('button', { class: 'icon', title: 'Copy username', onclick: () => copy(e.username, 'Username') }, icon('user')));
  if (e.type !== 'note') actions.push(h('button', { class: 'icon', title: e.type === 'apikey' ? 'Copy secret' : 'Copy password', onclick: () => copySecret(e) }, icon('copy')));
  if (e.hasTotp) actions.push(h('button', { class: 'icon', title: 'Copy 2FA code', onclick: () => copyTotp(e) }, icon('clock')));
  const sub = e.type === 'apikey' ? `${e.envName || ''} · ${e.masked || ''}` : e.type === 'note' ? 'Note' : [e.username, e.host].filter(Boolean).join(' · ');
  return h('div', { class: 'item' + (selected ? ' sel' : '') }, avatar(e), h('div', { class: 'meta' }, h('div', { class: 't' }, e.title), h('div', { class: 's' }, sub)), actions);
}

async function fill(e) {
  const r = await bg({ type: 'fill-entry', tabId: S.tab.id, id: e.id }).catch((ex) => (toast(ex.message, true), null));
  if (r?.filled) {
    // The 2FA prompt usually comes next: have the code ready on the clipboard.
    if (r.totp) await copy(r.totp, '2FA code').catch(() => {});
    window.close();
  } else if (r) toast('No login form found on this page — copied the password instead'), copySecret(e);
}

async function copyTotp(e) {
  try {
    const { code } = await rpc('totp.code', { id: e.id });
    await copy(code, '2FA code');
  } catch (ex) {
    toast(ex.message, true);
  }
}

async function copySecret(e) {
  const { entry } = await rpc('entries.get', { id: e.id });
  const v = entry.type === 'apikey' ? entry.secret : entry.password;
  if (!v) return toast('Nothing to copy', true);
  copy(v, entry.type === 'apikey' ? 'Secret' : 'Password');
  rpc('entries.touch', { id: e.id }).catch(() => {});
}

async function renderGen(fresh = true) {
  if (fresh) S.gen = await rpc('generator.generate');
  const pending = S.tab ? await bg({ type: 'generated', tabId: S.tab.id }).catch(() => null) : null;
  genBox.replaceChildren(...[
    h('h2', {}, 'New password', h('span', { class: 'site', style: { 'margin-left': 'auto', 'font-weight': '400', color: 'var(--muted)' } }, `${S.gen.entropy} bits`)),
    h('div', { class: 'gen' },
      h('div', { class: 'pw', title: 'Click to copy', onclick: () => copy(S.gen.password, 'Password') }, colorize(S.gen.password)),
      h('button', { class: 'icon', title: 'Another one', onclick: () => renderGen(true) }, icon('refresh')),
      h('button', { class: 'icon', title: 'Copy', onclick: () => copy(S.gen.password, 'Password') }, icon('copy')),
      S.site ? h('button', { class: 'btn', title: 'Fill into the page', onclick: async () => {
        const r = await bg({ type: 'fill-generated', tabId: S.tab.id, password: S.gen.password });
        if (r?.ok) window.close();
        else toast('Click into a password field on the page first', true);
      } }, 'Fill') : null),
    pending && Date.now() - pending.at < 3600000 ? h('div', { class: 'empty' }, 'Generated on this tab earlier: ', h('button', { class: 'btn', style: { height: '24px' }, onclick: () => copy(pending.password, 'Generated password') }, 'Copy it')) : null,
  ].filter(Boolean));
}

let searchSeq = 0;
async function search(q) {
  const seq = ++searchSeq;
  if (!q) {
    resultsBox.replaceChildren();
    siteBox.classList.remove('hidden');
    return;
  }
  const { entries } = await rpc('entries.list', { query: q, limit: 8 });
  if (seq !== searchSeq) return;
  S.results = entries;
  S.sel = 0;
  siteBox.classList.add('hidden');
  renderResults();
}

function renderResults() {
  const onSiteIds = new Set((S.site?.logins || []).map((l) => l.id));
  resultsBox.replaceChildren(
    h('div', { class: 'sec' }, h('h2', {}, 'Results ', h('kbd', {}, 'Enter'), ' copies'), S.results.length ? S.results.map((e, i) => entryRow(e, onSiteIds.has(e.id), i === S.sel)) : h('div', { class: 'empty' }, 'Nothing found.')),
  );
}

async function main() {
  const st = await bg({ type: 'state' });
  if (!st.connected) return showNoHost(st.hostError);
  if (!st.initialized || st.locked) return showUnlock(st.initialized);
  S.tab = await activeTab();
  await loadSite();
  const input = h('input', { type: 'search', placeholder: 'Search vault…', autocomplete: 'off', spellcheck: 'false', oninput: (e) => search(e.target.value.trim()), onkeydown: (e) => {
    if (!S.results.length || !input.value) return;
    if (e.key === 'ArrowDown') (e.preventDefault(), (S.sel = Math.min(S.results.length - 1, S.sel + 1)), renderResults());
    if (e.key === 'ArrowUp') (e.preventDefault(), (S.sel = Math.max(0, S.sel - 1)), renderResults());
    if (e.key === 'Enter') copySecret(S.results[S.sel]);
  } });
  const top = h('div', { class: 'top' },
    h('div', { class: 'searchwrap' }, icon('search'), input),
    h('button', { class: 'icon', title: 'Open vault', onclick: openVault }, icon('external')),
    h('button', { class: 'lockstate', title: 'Lock the vault', onclick: async () => (await rpc('vault.lock'), main()) }, icon('unlock'), h('span', {}, 'Unlocked')));
  const foot = h('div', { class: 'foot' },
    S.site ? h('button', { class: 'btn', onclick: () => renderAdd(true) }, icon('plus'), ' Add login') : null,
    h('button', { class: 'btn', onclick: openVault }, 'Open vault'));
  app.replaceChildren(top, pendingBox, resultsBox, addBox, siteBox, genBox, foot);
  renderSite();
  renderPending();
  await renderGen();
  input.focus();
}

/** Inline "Add login" form: a username plus the password currently shown in the generator. */
function renderAdd(open) {
  addBox.replaceChildren();
  if (!open || !S.site) return;
  const user = h('input', { type: 'text', placeholder: 'Username or email', autocomplete: 'off', spellcheck: 'false' });
  const err = h('div', { class: 'err' });
  const save = h('button', { class: 'btn primary', type: 'submit' }, 'Save with generated password');
  const form = h('form', { class: 'sec add', onsubmit: async (e) => {
    e.preventDefault();
    save.disabled = true;
    try {
      const { entry } = await rpc('entries.create', { entry: { type: 'login', url: S.tab.url, username: user.value.trim(), password: S.gen.password } });
      toast(`Saved ${entry.title} with the generated password`);
      renderAdd(false);
      await loadSite();
      renderSite();
    } catch (ex) {
      err.textContent = ex.message;
      save.disabled = false;
    }
  } }, h('h2', {}, 'Add login for ', h('span', { class: 'site' }, S.site.site)), user, err,
    h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', onclick: () => renderAdd(false) }, 'Cancel'), save));
  addBox.append(form);
  user.focus();
}

main().catch((e) => (e.code === 'NO_HOST' ? showNoHost(e.message) : toast(e.message, true)));
