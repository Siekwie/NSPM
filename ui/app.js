// NSPM vault app. Search-first, everything important one click away.

import { generate, entropyOf, estimateStrength, DEFAULT_OPTIONS } from '/core/generator.js';
import { detectSecret, toEnvName } from '/core/secrets.js';
import { makeReference } from '/core/envfile.js';
import { parseOtpAuth, generateTotpAsync, groupCode } from '/core/totp.js';
import { h, clear, icon, avatar, timeAgo, colorize } from '/dom.js';

// --- RPC ---------------------------------------------------------------------------------

class ApiError extends Error {
  constructor(msg, code) {
    super(msg);
    this.code = code;
  }
}

async function api(method, params = {}) {
  const res = await fetch('/rpc', { method: 'POST', headers: { 'content-type': 'application/json', 'x-nspm': '1' }, body: JSON.stringify({ method, params }) });
  if (res.status === 401) {
    showExpired();
    throw new ApiError('Session expired', 'UNAUTHORIZED');
  }
  const json = await res.json();
  if (json.error) {
    if (json.code === 'LOCKED') lockedNow();
    throw new ApiError(json.error, json.code);
  }
  return json.result;
}

// --- state -------------------------------------------------------------------------------

const S = {
  status: null,
  entries: [],
  stats: { total: 0, byType: {}, reused: [], weak: [], trash: 0 },
  tags: [],
  view: 'all',
  query: '',
  selected: null, // id
  draft: null, // entry being edited (full, with secrets)
  original: null,
  isNew: false,
  reveal: {},
  gen: { ...DEFAULT_OPTIONS },
  genValue: '',
  settings: null,
};
const root = document.getElementById('root');
const $ = {};

// --- toasts & clipboard ---------------------------------------------------------------------

function toast(msg, { action, onAction, error = false, ms = 3200 } = {}) {
  const t = h('div', { class: 'toast' + (error ? ' err' : '') }, msg, action && h('button', { onclick: () => (onAction(), t.remove()) }, action));
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), ms);
}

let clipTimer = null;
async function copy(text, label = 'Copied') {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    return toast('Clipboard is not available', { error: true });
  }
  const secs = S.settings?.clipboardClearSeconds ?? 30;
  clearTimeout(clipTimer);
  // Clearing fails when the tab is not focused any more; that is fine, nothing to tell the user.
  if (secs > 0) clipTimer = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), secs * 1000);
  toast(secs > 0 ? `${label} · clears in ${secs}s` : label);
}

// --- dialogs -------------------------------------------------------------------------------
// In-app replacement for window.confirm / window.prompt. Resolves with the input value (or true)
// on confirm and with null on cancel.
let openDialog = null;
function dialog({ title, message, input = null, placeholder = '', confirm = 'OK', cancel = 'Cancel', danger = false } = {}) {
  openDialog?.close(null);
  return new Promise((resolve) => {
    const previous = document.activeElement;
    const field = input ? h('input', { type: input, placeholder, autocomplete: input === 'password' ? 'current-password' : 'off', spellcheck: 'false', 'aria-label': placeholder || title || message }) : null;
    const ok = h('button', { class: 'btn primary' + (danger ? ' danger' : ''), type: 'submit' }, confirm);
    const no = h('button', { class: 'btn ghost', type: 'button', onclick: () => close(null) }, cancel);
    const form = h('form', { onsubmit: (e) => (e.preventDefault(), close(field ? field.value : true)) },
      title ? h('h2', { id: 'dialog-title' }, title) : null,
      message ? h('p', { id: 'dialog-text' }, message) : null,
      field,
      h('div', { class: 'dialog-actions' }, no, ok));
    const card = h('div', { class: 'dialog' + (danger ? ' danger' : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': title ? 'dialog-title' : undefined, 'aria-describedby': message ? 'dialog-text' : undefined }, form);
    const overlay = h('div', { class: 'overlay', onmousedown: (e) => e.target === overlay && close(null) }, card);
    const onKey = (e) => {
      if (e.key === 'Escape') (e.preventDefault(), close(null));
      else if (e.key === 'Tab') {
        // Keep focus inside the dialog.
        const items = [...card.querySelectorAll('input, button')].filter((x) => !x.disabled);
        const i = items.indexOf(document.activeElement);
        const next = e.shiftKey ? (i <= 0 ? items.length - 1 : i - 1) : (i < 0 || i === items.length - 1 ? 0 : i + 1);
        e.preventDefault();
        items[next]?.focus();
      }
    };
    const close = (value) => {
      if (openDialog?.el !== overlay) return;
      openDialog = null;
      document.removeEventListener('keydown', onKey, true);
      overlay.remove();
      previous?.focus?.();
      resolve(value);
    };
    openDialog = { el: overlay, close };
    document.addEventListener('keydown', onKey, true);
    document.body.append(overlay);
    (field || (danger ? no : ok)).focus();
  });
}

const confirmDialog = (message, opts = {}) => dialog({ message, confirm: 'OK', ...opts }).then((v) => v !== null);

// Narrow screens stack the list and the detail; `has-detail` then decides which one is visible.
const narrowMq = window.matchMedia('(max-width: 900px)');
const isNarrow = () => narrowMq.matches;

// --- gate screens (setup / unlock) ---------------------------------------------------------

function logo() {
  return h('span', { class: 'logo' }, h('span', { class: 'mark' }, icon('lock')), 'NSPM');
}

function showGate({ title, text, button, confirm = false, onSubmit }) {
  const pw = h('input', { type: 'password', placeholder: 'Master password', autocomplete: confirm ? 'new-password' : 'current-password', autofocus: true });
  const pw2 = confirm ? h('input', { type: 'password', placeholder: 'Repeat master password', autocomplete: 'new-password' }) : null;
  const meter = confirm ? h('div', { class: 'hint muted' }) : null;
  const err = h('div', { class: 'error' });
  const btn = h('button', { class: 'btn primary', type: 'submit' }, button);
  if (confirm) {
    pw.addEventListener('input', () => {
      const s = estimateStrength(pw.value);
      clear(meter, h('span', { class: `meter s${s.score}` }, h('i'), h('i'), h('i'), h('i'), h('i')), ' ', pw.value ? s.label : 'Tip: a few random words make a strong, memorable password');
    });
    pw.dispatchEvent(new Event('input'));
  }
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = '';
      if (confirm && pw.value !== pw2.value) return (err.textContent = 'Passwords do not match');
      btn.disabled = true;
      btn.textContent = 'Working…';
      try {
        await onSubmit(pw.value);
      } catch (ex) {
        err.textContent = ex.message;
        pw.select();
      } finally {
        btn.disabled = false;
        btn.textContent = button;
      }
    },
  }, pw, pw2, meter, err, btn);
  clear(root, h('div', { class: 'gate' }, h('div', { class: 'card' }, logo(), h('h1', {}, title), h('p', {}, text), form)));
  pw.focus();
}

function showSetup() {
  showGate({
    title: 'Create your vault',
    text: 'Everything is encrypted on this device with your master password. It cannot be recovered, so pick one you will remember.',
    button: 'Create vault',
    confirm: true,
    onSubmit: async (password) => {
      await api('vault.init', { password });
      await boot();
    },
  });
}

function showUnlock() {
  showGate({
    title: 'Welcome back',
    text: 'Enter your master password to unlock.',
    button: 'Unlock',
    onSubmit: async (password) => {
      await api('vault.unlock', { password });
      await boot();
    },
  });
}

function showExpired() {
  clear(root, h('div', { class: 'gate' }, h('div', { class: 'card' }, logo(), h('h1', {}, 'Session ended'), h('p', {}, 'Open the vault again from the browser extension or with "nspm ui".'))));
}

function lockedNow() {
  stopTotp();
  if (S.status && !S.status.locked) {
    S.status.locked = true;
    showUnlock();
  }
}

// --- app shell ----------------------------------------------------------------------------

function renderShell() {
  $.search = h('input', {
    type: 'search',
    placeholder: 'Search logins, API keys, notes…',
    value: S.query,
    oninput: (e) => {
      S.query = e.target.value;
      if (S.view === 'settings') S.view = 'all';
      refresh();
    },
    onkeydown: onSearchKey,
    spellcheck: 'false',
    autocomplete: 'off',
  });
  $.newBtn = h('button', { class: 'btn primary', onclick: () => newEntry('login'), title: 'New entry (Ctrl+N)' }, icon('plus'), 'New');
  const top = h(
    'div',
    { class: 'topbar' },
    logo(),
    h('div', { class: 'search' }, icon('search'), $.search, h('kbd', {}, '/')),
    h('div', { class: 'spacer' }),
    $.newBtn,
    h('button', { class: 'btn', onclick: lock, title: 'Lock (Ctrl+L)' }, icon('lock'), 'Lock'),
  );
  $.gen = h('div', { class: 'genbar' });
  $.sidebar = h('nav', { class: 'sidebar' });
  $.list = h('div', { class: 'listpane' });
  $.detail = h('div', { class: 'detail' });
  $.main = h('div', { class: 'main' }, $.sidebar, $.list, $.detail);
  clear(root, h('div', { class: 'app' }, top, $.gen, $.main));
  renderGen();
}

// --- generator strip ------------------------------------------------------------------------

function regen() {
  S.genValue = generate(S.gen);
  renderGen();
}

function renderGen() {
  const o = S.gen;
  const bits = Math.round(entropyOf(o));
  const score = bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const toggle = (key, label) => h('button', { class: o[key] ? 'on' : '', onclick: () => ((S.gen = { ...o, [key]: !o[key] }), regen()) }, label);
  const mode = (m, label) => h('button', { class: o.mode === m ? 'on' : '', onclick: () => ((S.gen = { ...o, mode: m }), regen()) }, label);
  const isWords = o.mode === 'passphrase';
  const range = h('input', {
    type: 'range',
    min: isWords ? 3 : o.mode === 'pin' ? 4 : 8,
    max: isWords ? 10 : o.mode === 'pin' ? 12 : 64,
    value: isWords ? o.words : o.length,
    oninput: (e) => {
      S.gen = { ...o, [isWords ? 'words' : 'length']: +e.target.value };
      regen();
    },
    'aria-label': 'Length',
  });
  clear(
    $.gen,
    h('span', { class: 'gen-label' }, 'Generator'),
    h('div', { class: 'gen-value', title: 'Click to copy (Ctrl+G)', onclick: () => copy(S.genValue, 'Password copied') }, colorize(S.genValue)),
    h('button', { class: 'icon-btn', title: 'New password', onclick: regen }, icon('refresh')),
    h('button', { class: 'btn sm primary', onclick: () => copy(S.genValue, 'Password copied') }, icon('copy'), 'Copy'),
    h('span', { class: `meter s${score}`, title: `${bits} bits of entropy` }, h('i'), h('i'), h('i'), h('i'), h('i')),
    h('span', { class: 'muted' }, `${bits} bits`),
    h(
      'div',
      { class: 'gen-opts' },
      h('div', { class: 'seg' }, mode('random', 'Random'), mode('passphrase', 'Words'), mode('pin', 'PIN')),
      range,
      h('span', {}, isWords ? `${o.words} words` : `${o.length}`),
      o.mode === 'random' ? h('div', { class: 'seg' }, toggle('upper', 'A-Z'), toggle('digits', '0-9'), toggle('symbols', '#$%')) : null,
    ),
  );
}

// --- sidebar --------------------------------------------------------------------------------

function renderSidebar() {
  const st = S.stats;
  const item = (view, ic, label, count, alert = false) =>
    h('button', { class: 'nav-item' + (S.view === view ? ' on' : '') + (alert && count ? ' alert' : ''), onclick: () => setView(view) }, icon(ic), label, count !== undefined ? h('span', { class: 'count' }, count) : null);
  clear(
    $.sidebar,
    item('all', 'grid', 'All items', st.total),
    item('login', 'globe', 'Logins', st.byType.login || 0),
    item('apikey', 'code', 'API keys', st.byType.apikey || 0),
    item('note', 'note', 'Notes', st.byType.note || 0),
    item('favorite', 'star', 'Favorites'),
    h('div', { class: 'nav-sep' }, 'Health'),
    item('reused', 'repeat', 'Reused', st.reused.length, true),
    item('weak', 'alert', 'Weak', st.weak.length, true),
    S.tags.length ? h('div', { class: 'nav-sep' }, 'Tags') : null,
    S.tags.map((t) => item('tag:' + t, 'tag', t)),
    h('div', { class: 'nav-sep' }, ''),
    item('trash', 'trash', 'Trash', st.trash || 0),
    item('settings', 'settings', 'Settings'),
  );
}

function setView(view) {
  S.view = view;
  // Switching category starts a fresh search; keeping a stale query would hide everything.
  if (S.query && $.search) $.search.value = S.query = '';
  if (view === 'settings') return renderSettings();
  restoreMain();
  refresh();
}

function restoreMain() {
  if ($.main.contains($.list)) return;
  clear($.main, $.sidebar, $.list, $.detail);
}

// --- list -----------------------------------------------------------------------------------

let refreshSeq = 0;
async function refresh() {
  const seq = ++refreshSeq;
  const v = S.view;
  const params = { query: S.query };
  if (['login', 'apikey', 'note'].includes(v)) params.type = v;
  if (v.startsWith('tag:')) params.tag = v.slice(4);
  if (v === 'trash') params.trash = true;
  let res;
  try {
    res = await api('entries.list', params);
  } catch (e) {
    // Session/lock errors already switched the screen; anything else deserves a word.
    if (e.code !== 'UNAUTHORIZED' && e.code !== 'LOCKED') toast(e.message || 'Could not load the vault', { error: true });
    return;
  }
  if (seq !== refreshSeq) return; // a newer keystroke won
  let entries = res.entries;
  if (v === 'reused') entries = entries.filter((e) => res.stats.reused.includes(e.id));
  if (v === 'weak') entries = entries.filter((e) => res.stats.weak.includes(e.id));
  if (v === 'favorite') entries = entries.filter((e) => e.favorite);
  S.entries = entries;
  S.stats = res.stats;
  S.tags = res.tags;
  renderSidebar();
  if (S.view === 'settings') return;
  restoreMain();
  renderList();
  // Keep the selection if possible, otherwise select the top hit so Enter works instantly.
  if (!S.isNew && !isDirty()) {
    if (!S.entries.some((e) => e.id === S.selected)) select(S.entries[0]?.id || null, { quiet: true });
    else if (S.selected) loadDetail(S.selected);
  }
}

function renderList() {
  const v = S.view;
  const label = v === 'trash' ? 'Trash — items are deleted after 30 days' : v === 'reused' ? 'Passwords used on more than one site' : v === 'weak' ? 'Weak passwords — change these first' : `${S.entries.length} ${S.entries.length === 1 ? 'item' : 'items'}`;
  const head = h('div', { class: 'list-head' }, label, h('span', { class: 'spacer' }), v === 'trash' && S.entries.length ? h('button', { class: 'btn sm danger', onclick: emptyTrash }, 'Empty trash') : null);
  if (!S.entries.length) {
    const empty = S.query
      ? h('div', { class: 'empty' }, `Nothing matches “${S.query}”.`, h('br'), h('button', { class: 'btn primary', onclick: () => newEntry('login', { title: S.query }) }, icon('plus'), `Create “${S.query}”`))
      : v === 'trash'
        ? h('div', { class: 'empty' }, 'Trash is empty.')
        : S.stats.total === 0
          ? h('div', { class: 'empty' }, h('strong', {}, 'Your vault is empty.'), h('br'), 'Add your first login, import from your browser in Settings, or just log in somewhere — the extension offers to save it.', h('br'), h('button', { class: 'btn primary', onclick: () => newEntry('login') }, icon('plus'), 'Add a login'))
          : h('div', { class: 'empty' }, 'Nothing here. Nice.');
    return clear($.list, head, empty);
  }
  const rows = S.entries.map((e) => {
    let sub = e.type === 'login' ? [e.username, e.host].filter(Boolean).join(' · ') : e.type === 'apikey' ? [e.envName, e.masked].filter(Boolean).join(' · ') : 'Secure note';
    if (v === 'trash' && e.deleted) sub = [sub, `deleted ${timeAgo(e.deleted)}`].filter(Boolean).join(' · ');
    const badges = [];
    if (S.stats.reused.includes(e.id)) badges.push(h('span', { class: 'badge warn' }, 'reused'));
    else if (S.stats.weak.includes(e.id)) badges.push(h('span', { class: 'badge warn' }, 'weak'));
    if (e.hasTotp) badges.push(h('span', { class: 'badge totp', title: 'Has a two-factor code' }, '2FA'));
    badges.push(expiryBadge(e));
    const actions = [];
    if (v === 'trash') actions.push(h('button', { class: 'btn sm', onclick: (ev) => (ev.stopPropagation(), restore(e.id)) }, icon('undo'), 'Restore'));
    else {
      if (e.type === 'login' && e.username) actions.push(h('button', { class: 'icon-btn', title: 'Copy username (Shift+Enter)', onclick: (ev) => (ev.stopPropagation(), copy(e.username, 'Username copied')) }, icon('user')));
      if (e.type !== 'note') actions.push(h('button', { class: 'icon-btn', title: `Copy ${e.type === 'apikey' ? 'secret' : 'password'} (Enter)`, onclick: (ev) => (ev.stopPropagation(), copySecret(e)) }, icon('copy')));
      if (e.hasTotp) actions.push(h('button', { class: 'icon-btn totp-copy', title: 'Copy 2FA code (Ctrl+Enter)', onclick: (ev) => (ev.stopPropagation(), copyTotp(e)) }, icon('clock')));
      if (e.type === 'login' && e.urls?.[0]) actions.push(h('a', { class: 'icon-btn', title: 'Open site', href: e.urls[0], target: '_blank', rel: 'noopener noreferrer', onclick: (ev) => ev.stopPropagation() }, icon('external')));
    }
    const row = h(
      'div',
      {
        class: 'row' + (e.id === S.selected ? ' sel' : ''),
        dataset: { id: e.id },
        role: 'option',
        tabindex: '0',
        'aria-selected': e.id === S.selected ? 'true' : 'false',
        onclick: () => select(e.id),
        ondblclick: () => e.type !== 'note' && copySecret(e),
        onkeydown: (ev) => {
          if (ev.target !== row) return; // the row's own buttons handle their keys
          if (ev.key === 'Enter' || ev.key === ' ') (ev.preventDefault(), select(e.id));
          else if (ev.key === 'ArrowDown') (ev.preventDefault(), row.nextElementSibling?.focus());
          else if (ev.key === 'ArrowUp') (ev.preventDefault(), (row.previousElementSibling?.classList.contains('row') ? row.previousElementSibling : $.search).focus());
        },
      },
      avatar(e),
      h('div', { class: 'meta' }, h('div', { class: 'title' }, e.title, ' ', badges), h('div', { class: 'sub' }, sub || '\u00a0')),
      h('div', { class: 'actions' }, actions),
    );
    return row;
  });
  $.list.setAttribute('role', 'listbox');
  $.list.setAttribute('aria-label', 'Vault items');
  clear($.list, head, rows);
}

/** "expired" / "expires soon" badge for API keys, shared by the list and the editor. */
function expiryBadge(e) {
  if (e.type !== 'apikey' || !e.expiresAt) return null;
  if (e.expiresAt < Date.now()) return h('span', { class: 'badge warn' }, 'expired');
  if (e.expiresAt < Date.now() + 14 * 86400000) return h('span', { class: 'badge warn' }, 'expires soon');
  return null;
}

function markSelectedRow(id) {
  for (const r of $.list.querySelectorAll('.row')) {
    const on = !!id && r.dataset.id === id;
    r.classList.toggle('sel', on);
    r.setAttribute('aria-selected', on ? 'true' : 'false');
  }
}

async function copySecret(e) {
  const { entry } = await api('entries.get', { id: e.id });
  const value = entry.type === 'apikey' ? entry.secret : entry.password;
  if (!value) return toast('No password saved for this entry');
  await copy(value, entry.type === 'apikey' ? 'Secret copied' : 'Password copied');
  api('entries.touch', { id: e.id }).catch(() => {});
}

/** Copy the current two-factor code of an entry (fetched from the agent, so it counts as a use). */
async function copyTotp(e) {
  try {
    const { code, expiresAt } = await api('totp.code', { id: e.id });
    const left = Math.max(1, Math.ceil((expiresAt - Date.now()) / 1000));
    await copy(code, `2FA code copied · valid ${left}s`);
  } catch (err) {
    if (err.code !== 'UNAUTHORIZED' && err.code !== 'LOCKED') toast(err.message, { error: true });
  }
}

// --- detail / editor --------------------------------------------------------------------------

async function confirmDiscard() {
  if (!isDirty()) return true;
  return confirmDialog('Discard unsaved changes?', { title: 'Unsaved changes', confirm: 'Discard', cancel: 'Keep editing', danger: true });
}

async function select(id, { quiet = false } = {}) {
  if (!quiet && !(await confirmDiscard())) return;
  if (id && id === S.selected && S.draft && !S.isNew && (quiet || !isDirty())) {
    // Already open and clean: just make sure it is visible (narrow screens), don't re-render.
    // (A dirty draft on an explicit click falls through: the user just confirmed discarding it.)
    if (!quiet) $.main.classList.add('has-detail');
    return;
  }
  S.selected = id;
  S.isNew = false;
  S.reveal = {};
  markSelectedRow(id);
  if (!id) {
    S.draft = S.original = null;
    $.main.classList.remove('has-detail');
    return renderEmptyDetail();
  }
  // A quiet selection (top hit, arrow keys) must not cover the list on a phone.
  await loadDetail(id, { open: !quiet });
}

async function loadDetail(id, { open = false } = {}) {
  try {
    const { entry } = await api('entries.get', { id });
    if (S.selected !== id) return;
    S.original = structuredClone(entry);
    S.draft = structuredClone(entry);
    if (open || !isNarrow()) $.main.classList.add('has-detail');
    renderDetail();
  } catch (e) {
    if (e.code !== 'UNAUTHORIZED' && e.code !== 'LOCKED') toast(e.message, { error: true });
  }
}

/** Narrow screens: go from the detail back to the list. */
async function goBack() {
  if (!(await confirmDiscard())) return;
  if (S.isNew) {
    S.isNew = false;
    S.draft = S.original = null;
    S.selected = null;
    markSelectedRow(null);
    renderEmptyDetail();
  } else if (S.original) {
    S.draft = structuredClone(S.original);
    renderDetail();
  }
  $.main.classList.remove('has-detail');
  ($.list.querySelector('.row.sel') || $.search)?.focus();
}

function renderEmptyDetail() {
  $.saveBar = null;
  stopTotp();
  clear(
    $.detail,
    h(
      'div',
      { class: 'empty' },
      h('p', {}, h('strong', {}, 'Shortcuts')),
      h('p', {}, h('kbd', {}, '/'), ' search  ', h('kbd', {}, '↑'), h('kbd', {}, '↓'), ' move  ', h('kbd', {}, 'Enter'), ' copy password'),
      h('p', {}, h('kbd', {}, 'Shift+Enter'), ' copy username  ', h('kbd', {}, 'Ctrl+Enter'), ' copy 2FA code  ', h('kbd', {}, 'Ctrl+G'), ' copy new password'),
      h('p', {}, h('kbd', {}, 'Ctrl+N'), ' new  ', h('kbd', {}, 'Ctrl+S'), ' save  ', h('kbd', {}, 'Ctrl+L'), ' lock'),
    ),
  );
}

async function newEntry(type, preset = {}, { quiet = false } = {}) {
  if (!quiet && !(await confirmDiscard())) return;
  if (S.view === 'settings') {
    S.view = 'all';
    restoreMain();
  }
  S.isNew = true;
  S.selected = null;
  S.reveal = { password: true, secret: true };
  markSelectedRow(null);
  const base = { type, title: '', urls: [], tags: [], fields: [], notes: '', favorite: false, history: [] };
  if (type === 'login') Object.assign(base, { username: '', password: generate(S.gen), totp: '' });
  if (type === 'apikey') Object.assign(base, { secret: '', envName: '', service: '', expiresAt: 0 });
  S.draft = { ...base, ...preset };
  S.original = null;
  $.main.classList.add('has-detail');
  renderDetail();
  $.detail.querySelector(type === 'login' ? '[data-k="urls"]' : type === 'apikey' ? '[data-k="secret"]' : '[data-k="title"]')?.focus();
}

function isDirty() {
  if (!S.draft) return false;
  if (S.draft.deleted) return false; // trashed entries are read-only
  if (S.isNew) return !!(S.draft.title || S.draft.username || S.draft.secret || S.draft.notes || S.draft.totp || S.draft.urls?.length);
  return JSON.stringify(S.draft) !== JSON.stringify(S.original);
}

function updateSavebar() {
  if (!$.saveBar || !$.saveBar.isConnected) return;
  const dirty = isDirty() || S.isNew;
  $.saveBar.classList.toggle('hidden', !dirty);
}

function bind(key, el, transform = (v) => v) {
  el.dataset.k = key;
  if (S.draft?.deleted) el.readOnly = true;
  el.addEventListener('input', () => {
    if (S.draft?.deleted) return;
    S.draft[key] = transform(el.value);
    updateSavebar();
  });
  return el;
}

function field(label, control, hint) {
  return h('div', { class: 'field' }, h('label', {}, label), h('div', { class: 'control' }, control), hint || null);
}

function secretInput(key, placeholder = '') {
  const shown = !!S.reveal[key];
  const input = bind(key, h('input', { type: shown ? 'text' : 'password', class: 'secret', value: S.draft[key] || '', placeholder, autocomplete: 'off', spellcheck: 'false' }));
  const eye = h('button', {
    class: 'icon-btn',
    title: shown ? 'Hide' : 'Show',
    onclick: () => {
      S.reveal[key] = !S.reveal[key];
      input.type = S.reveal[key] ? 'text' : 'password';
      clear(eye, icon(S.reveal[key] ? 'eyeOff' : 'eye'));
    },
  }, icon(shown ? 'eyeOff' : 'eye'));
  return [input, eye, h('button', { class: 'icon-btn', title: 'Copy', onclick: () => copy(input.value, key === 'secret' ? 'Secret copied' : 'Password copied') }, icon('copy'))];
}

// --- two-factor codes ---------------------------------------------------------------------------
// One live code at a time (the open entry). The secret never leaves the page: the code is
// computed here with WebCrypto, refreshed every period, with a countdown ring.

let totpTimer = null;
function stopTotp() {
  clearInterval(totpTimer);
  totpTimer = null;
}

function totpBox(setup, entryId) {
  let parsed;
  try {
    parsed = parseOtpAuth(setup);
  } catch (e) {
    return h('div', { class: 'hint warn' }, e.message);
  }
  const codeEl = h('span', { class: 'totp-code', title: 'Click to copy' }, '······');
  const ring = h('span', { class: 'totp-ring', style: { '--p': '100' }, 'aria-hidden': 'true' });
  const secs = h('span', { class: 'totp-secs' }, '');
  let current = null;
  const copyCode = async () => {
    if (!current) return;
    await copy(current.code, '2FA code copied');
    if (entryId) api('entries.touch', { id: entryId }).catch(() => {});
  };
  codeEl.addEventListener('click', copyCode);
  const box = h('div', { class: 'totp-box' }, ring, codeEl, secs, h('span', { class: 'spacer' }), h('button', { class: 'btn sm', onclick: copyCode }, icon('copy'), 'Copy code'));
  const timer = setInterval(tick, 500);
  totpTimer = timer;
  let started = false;
  async function tick() {
    // The first tick runs before the box is in the DOM; afterwards a detached box stops itself.
    if (started && !box.isConnected) return clearInterval(timer);
    started = true;
    const now = Date.now();
    if (!current || now >= current.expiresAt) {
      try {
        current = await generateTotpAsync(parsed, now);
      } catch (e) {
        clearInterval(timer);
        codeEl.textContent = '—';
        secs.textContent = e.message;
        return;
      }
      codeEl.textContent = groupCode(current.code);
    }
    const left = Math.max(0, (current.expiresAt - now) / 1000);
    ring.style.setProperty('--p', String(Math.round((left / current.period) * 100)));
    ring.classList.toggle('low', left < 6);
    secs.textContent = `${Math.ceil(left)}s`;
  }
  tick();
  return box;
}

function renderDetail() {
  const d = S.draft;
  if (!d) return renderEmptyDetail();
  stopTotp();
  const trash = !!d.deleted;
  // Trashed entries are shown read-only: the only way out of the trash is Restore.
  const edit = (btn) => (trash ? null : btn);
  const title = bind('title', h('input', { type: 'text', class: 'title-input', value: d.title, placeholder: d.type === 'apikey' ? 'Name, e.g. Stripe live' : d.type === 'note' ? 'Title' : 'Name (defaults to the site)' }));
  const fav = h('button', { class: 'icon-btn', title: 'Favorite', onclick: () => ((d.favorite = !d.favorite), clear(fav, icon('star', d.favorite ? 'filled' : '')), updateSavebar()) }, icon('star', d.favorite ? 'filled' : ''));
  const back = h('button', { class: 'btn ghost back', title: 'Back to the list', onclick: goBack }, icon('undo'), 'Back');
  const head = h('div', { class: 'detail-head' }, avatar({ ...d, host: (d.urls?.[0] || '').replace(/^https?:\/\//, '') }, true), title, edit(fav));
  const notice = trash ? h('div', { class: 'notice' }, icon('trash'), `In the trash since ${timeAgo(d.deleted)} — restore it to edit.`) : null;

  const typeTabs = S.isNew
    ? h('div', { class: 'type-tabs seg' }, ['login', 'apikey', 'note'].map((t) => h('button', { class: d.type === t ? 'on' : '', onclick: () => newEntry(t, { title: d.title }, { quiet: true }) }, { login: 'Login', apikey: 'API key', note: 'Note' }[t])))
    : null;

  const body = [];
  if (d.type === 'login') {
    body.push(field('Website', bind('urls', h('input', { type: 'url', value: (d.urls || []).join(', '), placeholder: 'https://example.com' }), (v) => v.split(/[,\s]+/).filter(Boolean))));
    body.push(field('Username or email', [bind('username', h('input', { type: 'text', value: d.username || '', autocomplete: 'off', spellcheck: 'false' })), h('button', { class: 'icon-btn', title: 'Copy', onclick: () => copy(S.draft.username, 'Username copied') }, icon('user'))]));
    const strength = h('div', { class: 'hint' });
    const pw = secretInput('password');
    const regenBtn = h('button', { class: 'icon-btn', title: 'Generate new password', onclick: () => {
      pw[0].value = generate(S.gen);
      S.reveal.password = true;
      pw[0].type = 'text';
      pw[0].dispatchEvent(new Event('input'));
    } }, icon('wand'));
    const showStrength = () => {
      const s = estimateStrength(pw[0].value);
      clear(strength, h('span', { class: `meter s${s.score}` }, h('i'), h('i'), h('i'), h('i'), h('i')), s.label, s.warnings[0] ? h('span', { class: 'muted' }, '· ' + s.warnings[0]) : null, S.stats.reused.includes(d.id) ? h('span', { class: 'badge warn' }, 'also used on another site') : null);
    };
    pw[0].addEventListener('input', showStrength);
    showStrength();
    body.push(field('Password', [...pw, edit(regenBtn)], strength));
    // Two-factor: paste the otpauth:// URI behind the QR code, or the secret shown next to it.
    const totpInput = bind('totp', h('input', { type: 'text', class: 'mono', value: d.totp || '', placeholder: 'otpauth://totp/… URI or the secret key (e.g. JBSW Y3DP EHPK 3PXP)', autocomplete: 'off', spellcheck: 'false' }));
    const saved = S.isNew ? '' : S.original?.totp || '';
    const totpHint = saved
      ? totpBox(saved, d.id)
      : h('div', { class: 'hint' }, 'When a site offers an authenticator app, pick “can’t scan the code” and paste the key here. Codes then appear here, in the extension popup and with ', h('code', { class: 'inline' }, 'nspm totp'), '.');
    body.push(field('Two-factor (TOTP)', [totpInput, d.totp ? h('button', { class: 'icon-btn', title: 'Copy secret', onclick: () => copy(totpInput.value, 'TOTP secret copied') }, icon('copy')) : null], totpHint));
  } else if (d.type === 'apikey') {
    const detected = h('div', { class: 'hint' });
    const sec = secretInput('secret', 'Paste the key or token');
    const envInput = bind('envName', h('input', { type: 'text', class: 'mono', value: d.envName || '', placeholder: 'ENV_VAR_NAME' }), (v) => v);
    const service = bind('service', h('input', { type: 'text', value: d.service || '', placeholder: 'Detected automatically' }));
    const onSecret = () => {
      const det = detectSecret(sec[0].value);
      clear(detected, det ? ['Looks like a ', h('strong', {}, det.service), ' key'] : '');
      if (det && S.isNew) {
        if (!service.value) (service.value = det.service), (S.draft.service = det.service);
        if (!envInput.value) (envInput.value = det.env), (S.draft.envName = det.env);
        if (!title.value) (title.value = det.service), (S.draft.title = det.service);
      }
    };
    sec[0].addEventListener('input', onSecret);
    onSecret();
    body.push(field('Secret', sec, detected));
    body.push(h('div', { class: 'settings-grid' }, field('Environment variable', envInput), field('Service', service)));
    if (!S.isNew) {
      const ref = makeReference(d.title, 'secret');
      body.push(field('Use it in code', h('div', { class: 'refbox' }, h('span', {}, ref), h('button', { class: 'icon-btn', title: 'Copy reference', onclick: () => copy(ref, 'Reference copied') }, icon('copy'))),
        h('div', { class: 'hint' }, 'Put ', h('code', { class: 'inline' }, `${d.envName || 'NAME'}=${ref}`), ' in .env.nspm and run ', h('code', { class: 'inline' }, 'nspm run -- <cmd>'))));
    }
    const exp = h('input', { type: 'date', value: d.expiresAt ? new Date(d.expiresAt).toISOString().slice(0, 10) : '', readonly: trash || undefined });
    exp.addEventListener('input', () => (trash ? null : ((S.draft.expiresAt = exp.value ? Date.parse(exp.value) : 0), updateSavebar())));
    const expBadge = expiryBadge(d);
    body.push(field('Expires (optional)', exp, expBadge ? h('div', { class: 'hint' }, expBadge) : null));
    body.push(field('Related URL', bind('urls', h('input', { type: 'url', value: (d.urls || []).join(', '), placeholder: 'https://dashboard.stripe.com/apikeys' }), (v) => v.split(/[,\s]+/).filter(Boolean))));
  }

  body.push(field('Tags', bind('tags', h('input', { type: 'text', value: (d.tags || []).join(', '), placeholder: d.type === 'apikey' ? 'project names, e.g. shop, staging' : 'work, family…' }), (v) => v.split(/[,\s]+/).filter(Boolean))));
  body.push(field('Notes', bind('notes', h('textarea', { value: d.notes || '', rows: d.type === 'note' ? 12 : 3 }))));

  // Custom fields (security questions, PINs, account numbers…)
  const fieldsBox = h('div');
  const renderFields = () =>
    clear(
      fieldsBox,
      (S.draft.fields || []).map((f, i) => {
        const name = h('input', { type: 'text', value: f.name, placeholder: 'Label', readonly: trash || undefined });
        const value = h('input', { type: f.hidden && !S.reveal['f' + i] ? 'password' : 'text', value: f.value, placeholder: 'Value', readonly: trash || undefined });
        name.addEventListener('input', () => (trash ? null : ((S.draft.fields[i].name = name.value), updateSavebar())));
        value.addEventListener('input', () => (trash ? null : ((S.draft.fields[i].value = value.value), updateSavebar())));
        return h('div', { class: 'custom-field' }, name, value, h('button', { class: 'icon-btn', title: 'Copy', onclick: () => copy(value.value, `${f.name || 'Field'} copied`) }, icon('copy')), edit(h('button', { class: 'icon-btn', title: 'Remove', onclick: () => (S.draft.fields.splice(i, 1), renderFields(), updateSavebar()) }, icon('x'))));
      }),
      trash ? null : h('div', { class: 'row-actions' },
        h('button', { class: 'btn sm ghost', onclick: () => ((S.draft.fields = [...(S.draft.fields || []), { name: '', value: '', hidden: false }]), renderFields(), updateSavebar()) }, icon('plus'), 'Add field'),
        h('button', { class: 'btn sm ghost', onclick: () => ((S.draft.fields = [...(S.draft.fields || []), { name: '', value: '', hidden: true }]), renderFields(), updateSavebar()) }, icon('lock'), 'Add hidden field'),
      ),
    );
  renderFields();
  body.push(h('div', { class: 'field' }, h('label', {}, 'More fields'), fieldsBox));

  // Password history: every change is kept, so nothing is ever lost.
  if (d.history?.length) {
    const secretKey = d.type === 'apikey' ? 'secret' : 'password';
    // Puts an old value back into the field as a draft; nothing changes until Save.
    const useOld = (value) => {
      const input = $.detail.querySelector(`[data-k="${secretKey}"]`);
      if (!input) return;
      input.value = value;
      S.reveal[secretKey] = true;
      input.type = 'text';
      input.dispatchEvent(new Event('input'));
      input.focus();
      toast('Previous value restored — press Save to keep it');
    };
    body.push(
      h('details', { class: 'history' }, h('summary', {}, `Previous ${d.type === 'apikey' ? 'secrets' : 'passwords'} (${d.history.length})`),
        h('ul', {}, d.history.map((x) => h('li', {},
          h('span', { class: 'mono' }, '•'.repeat(Math.min(16, x.value.length))),
          h('span', { class: 'muted' }, timeAgo(x.changedAt)),
          edit(d.type !== 'note' ? h('button', { class: 'btn sm ghost', title: 'Put this value back into the field (not saved until you press Save)', onclick: () => useOld(x.value) }, icon('undo'), 'Use this') : null),
          h('button', { class: 'icon-btn', title: 'Copy', onclick: () => copy(x.value, 'Old password copied') }, icon('copy')))))),
    );
  }
  if (!S.isNew) body.push(h('div', { class: 'timestamps' }, `Created ${timeAgo(d.createdAt)} · changed ${timeAgo(d.updatedAt)} · last used ${timeAgo(d.usedAt)}`));

  $.saveBar = trash
    ? null
    : h(
        'div',
        { class: 'savebar' + (S.isNew || isDirty() ? '' : ' hidden') },
        h('button', { class: 'btn primary', onclick: save }, S.isNew ? 'Save' : 'Save changes', ' ', h('kbd', {}, 'Ctrl+S')),
        h('button', { class: 'btn ghost', onclick: discard }, S.isNew ? 'Cancel' : 'Discard'),
      );
  const footer = !S.isNew
    ? h('div', { class: 'row-actions detail-footer' },
        trash
          ? [h('button', { class: 'btn primary', onclick: () => restore(d.id) }, icon('undo'), 'Restore'), h('span', { class: 'muted' }, 'Deleted for good 30 days after it was moved to the trash, or with “Empty trash”.')]
          : h('button', { class: 'btn danger', onclick: () => remove(d.id) }, icon('trash'), 'Move to trash'),
        d.type === 'login' && d.urls?.[0] ? h('a', { class: 'btn', href: d.urls[0], target: '_blank', rel: 'noopener noreferrer' }, icon('external'), 'Open site') : null)
    : null;
  $.detail.classList.toggle('readonly', trash);
  clear($.detail, back, typeTabs, notice, head, body, footer, $.saveBar);
}

async function save() {
  const d = S.draft;
  if (!d || d.deleted) return;
  try {
    if (d.type === 'apikey' && !d.secret) throw new Error('The secret is empty');
    if (S.isNew) {
      const { entry } = await api('entries.create', { entry: d });
      S.isNew = false;
      S.selected = entry.id;
      toast(`Saved ${entry.title}`);
    } else {
      const { entry } = await api('entries.update', { id: d.id, patch: d });
      toast(`Saved ${entry.title}`);
    }
    S.original = S.draft = null;
    await refresh();
  } catch (e) {
    toast(e.message, { error: true });
  }
}

function discard() {
  if (S.isNew) {
    S.isNew = false;
    S.draft = null;
    return select(S.entries[0]?.id || null, { quiet: true });
  }
  S.draft = structuredClone(S.original);
  renderDetail();
}

async function remove(id) {
  const { entry } = await api('entries.delete', { id });
  S.original = S.draft = null;
  toast(`Moved ${entry.title} to trash`, { action: 'Undo', onAction: () => restore(id), ms: 6000 });
  await refresh();
}

async function restore(id) {
  const { entry } = await api('entries.restore', { id });
  toast(`Restored ${entry.title}`);
  await refresh();
}

async function emptyTrash() {
  if (!(await confirmDialog('Permanently delete everything in the trash? This cannot be undone.', { title: 'Empty trash', confirm: 'Delete permanently', danger: true }))) return;
  const { purged } = await api('entries.emptyTrash');
  toast(`Deleted ${purged} items for good`);
  await refresh();
}

async function lock() {
  await api('vault.lock').catch(() => {});
  lockedNow();
}

// --- settings ---------------------------------------------------------------------------------

const MODE_LABELS = { ask: 'Ask each time', auto: 'Automatically', manual: 'Only when I ask' };
const ACTION_LABELS = { autofill: 'Fill logins', save: 'Save & update logins', generate: 'Suggest new passwords' };

function modeSelect(value, onchange, includeDefault = false) {
  const sel = h('select', { onchange: (e) => onchange(e.target.value) },
    includeDefault ? h('option', { value: '' }, 'Default') : null,
    Object.entries(MODE_LABELS).map(([v, l]) => h('option', { value: v }, l)));
  sel.value = value || '';
  return sel;
}

async function renderSettings() {
  const [{ settings }, { policies }, sync, status] = await Promise.all([api('settings.get'), api('policy.list'), api('sync.status'), api('status')]);
  S.settings = settings;
  renderSidebar();
  const setDefault = async (action, mode) => {
    await api('settings.update', { patch: { defaults: { [action]: mode } } });
    toast('Saved');
  };

  // Browser behaviour: the "ask / automatic / manual" choice per action, plus per-site memory.
  const policyRows = policies.length
    ? h('table', {},
        h('tr', {}, h('th', {}, 'Site'), Object.values(ACTION_LABELS).map((l) => h('th', {}, l)), h('th')),
        policies.map((p) => h('tr', {},
          h('td', {}, h('strong', {}, p.site)),
          Object.keys(ACTION_LABELS).map((a) => h('td', {}, modeSelect(p[a], async (mode) => {
            await api('policy.set', { site: p.site, action: a, mode: mode || null });
            toast(`Updated ${p.site}`);
          }, true))),
          h('td', {}, h('button', { class: 'btn sm ghost', onclick: async () => (await api('policy.clear', { site: p.site }), renderSettings()) }, 'Forget')))))
    : h('p', { class: 'muted' }, 'No remembered choices yet. When the extension asks “fill / save / generate?” tick “Remember for this site” and it shows up here.');

  const browser = h('section', {},
    h('h2', {}, 'Browser'),
    h('p', {}, 'For each action NSPM can ask you, do it automatically, or stay quiet until you click the extension. Choices you remember for a site override these defaults.'),
    h('div', { class: 'grid2' }, Object.entries(ACTION_LABELS).map(([a, l]) => field(l, modeSelect(settings.defaults[a], (m) => setDefault(a, m))))),
    h('h3', {}, 'Remembered per site'),
    policyRows,
    h('p', { class: 'muted' }, 'Set up the extension: run ', h('code', { class: 'inline' }, 'nspm browser install'), ', then load the ', h('code', { class: 'inline' }, 'extension'), ' folder via “Load unpacked” in chrome://extensions or brave://extensions.'),
  );

  const autoLock = h('input', { type: 'number', min: 0, max: 1440, value: settings.autoLockMinutes });
  const clip = h('input', { type: 'number', min: 0, max: 600, value: settings.clipboardClearSeconds });
  const matchSel = h('select', {}, h('option', { value: 'site' }, 'Whole site (github.com covers gist.github.com)'), h('option', { value: 'host' }, 'Exact host only'));
  matchSel.value = settings.matchMode;
  const saveSec = async () => {
    await api('settings.update', { patch: { autoLockMinutes: +autoLock.value, clipboardClearSeconds: +clip.value, matchMode: matchSel.value } });
    S.settings = (await api('settings.get')).settings;
    toast('Saved');
  };
  for (const el of [autoLock, clip, matchSel]) el.addEventListener('change', saveSec);
  const cur = h('input', { type: 'password', placeholder: 'Current master password', autocomplete: 'current-password' });
  const nxt = h('input', { type: 'password', placeholder: 'New master password', autocomplete: 'new-password' });
  const rep = h('input', { type: 'password', placeholder: 'Repeat new password', autocomplete: 'new-password' });
  const pwMeter = h('div', { class: 'hint muted' });
  const pwErr = h('div', { class: 'error', role: 'alert' });
  const showPwStrength = () => {
    const st = estimateStrength(nxt.value);
    clear(pwMeter, h('span', { class: `meter s${st.score}` }, h('i'), h('i'), h('i'), h('i'), h('i')), ' ', nxt.value ? st.label : 'At least 8 characters; a few random words make a strong, memorable password');
  };
  nxt.addEventListener('input', () => (showPwStrength(), (pwErr.textContent = '')));
  rep.addEventListener('input', () => (pwErr.textContent = ''));
  showPwStrength();
  const changeBtn = h('button', { class: 'btn', onclick: async () => {
    pwErr.textContent = '';
    if (!cur.value) return ((pwErr.textContent = 'Enter your current master password'), cur.focus());
    if (nxt.value.length < 8) return ((pwErr.textContent = 'The new password must be at least 8 characters'), nxt.focus());
    if (nxt.value !== rep.value) return ((pwErr.textContent = 'The new passwords do not match'), rep.focus(), rep.select());
    changeBtn.disabled = true;
    try {
      await api('vault.changePassword', { current: cur.value, next: nxt.value });
      cur.value = nxt.value = rep.value = '';
      showPwStrength();
      toast('Master password changed');
    } catch (e) {
      pwErr.textContent = e.message;
      toast(e.message, { error: true });
    } finally {
      changeBtn.disabled = false;
    }
  } }, 'Change');
  const security = h('section', {},
    h('h2', {}, 'Security'),
    h('div', { class: 'grid2' }, field('Auto-lock after (minutes, 0 = never)', autoLock), field('Clear clipboard after (seconds)', clip), field('Match logins on', matchSel)),
    h('h3', {}, 'Change master password'),
    h('div', { class: 'grid2' }, field('Current master password', cur), field('New master password', nxt, pwMeter), field('Repeat new password', rep)),
    h('div', { class: 'row-actions' }, changeBtn, pwErr),
    h('p', { class: 'muted' }, `Vault file: ${status.vaultPath}`),
  );

  const genSection = h('section', {},
    h('h2', {}, 'Generator'),
    h('p', {}, 'The generator bar at the top uses these settings. The browser extension uses your saved default.'),
    h('div', { class: 'row-actions' },
      h('button', { class: 'btn', onclick: async () => (await api('settings.update', { patch: { generator: S.gen } }), toast('Generator default saved')) }, 'Use current generator settings as default'),
      h('span', { class: 'muted' }, `Current default: ${settings.generator.mode === 'passphrase' ? settings.generator.words + ' words' : settings.generator.mode === 'pin' ? settings.generator.length + '-digit PIN' : settings.generator.length + ' characters'}`)),
  );

  const fileInput = h('input', { type: 'file', accept: '.csv,.json', class: 'hidden', onchange: async (e) => {
    const f = e.target.files[0];
    if (!f) return;
    try {
      const r = await api('import', { text: await f.text(), filename: f.name });
      toast(`Imported ${r.imported} items${r.duplicates ? `, ${r.duplicates} duplicates skipped` : ''}`, { ms: 5000 });
      await refresh();
    } catch (ex) {
      toast(ex.message, { error: true });
    }
    e.target.value = '';
  } });
  const download = async (format) => {
    const { text, filename } = await api('export', { format });
    const a = h('a', { href: URL.createObjectURL(new Blob([text], { type: 'text/plain' })), download: filename });
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast('Export downloaded — it is not encrypted, keep it safe');
  };
  const data = h('section', {},
    h('h2', {}, 'Import & export'),
    h('p', {}, 'Coming from Chrome, Brave or Edge? Export passwords there (Settings → Passwords → Export) and drop the CSV here. Bitwarden, 1Password and LastPass exports work too.'),
    h('div', { class: 'row-actions' }, fileInput, h('button', { class: 'btn primary', onclick: () => fileInput.click() }, 'Import file…'), h('button', { class: 'btn', onclick: () => download('json') }, 'Export JSON'), h('button', { class: 'btn', onclick: () => download('csv') }, 'Export CSV (logins)')),
  );

  const syncUrl = h('input', { type: 'url', placeholder: 'https://sync.example.com' });
  const syncToken = h('input', { type: 'password', placeholder: 'Account token' });
  const syncSection = h('section', {},
    h('h2', {}, 'Sync', h('span', { class: 'pro' }, 'PRO')),
    sync.enabled
      ? [h('p', {}, `Syncing with ${sync.url}${sync.account ? ` as ${sync.account}` : ''}. Last sync ${timeAgo(sync.lastSyncAt)}.`, sync.lastError ? h('span', { class: 'badge warn' }, sync.lastError) : null),
         h('div', { class: 'row-actions' },
          h('button', { class: 'btn', onclick: () => syncNow() }, icon('refresh'), 'Sync now'),
          h('button', { class: 'btn ghost danger', onclick: async () => (await api('sync.disable'), renderSettings()) }, 'Turn off'))]
      : [h('p', {}, 'Your vault is local only — nothing leaves this device. NSPM Pro adds end-to-end encrypted sync between your devices: the server only ever sees ciphertext.'),
         h('div', { class: 'row-actions' }, syncUrl, syncToken, h('button', { class: 'btn primary', onclick: async () => {
           try {
             await api('sync.configure', { url: syncUrl.value, token: syncToken.value });
             toast('Sync is on');
           } catch (e) {
             if (e.code === 'NEEDS_PASSWORD') return syncNow(true);
             toast(e.message, { error: true });
           }
           renderSettings();
         } }, 'Turn on sync'))],
  );

  const dev = h('section', {},
    h('h2', {}, 'Developers'),
    h('p', {}, 'Keep API keys out of .env files and shell history.'),
    h('pre', { class: 'refbox' }, h('span', {}, [
      'nspm import-env .env        # move secrets into the vault, writes .env.nspm with references',
      'nspm run -- npm start       # run with secrets injected as env vars',
      'nspm env -p shop            # print a project’s keys as dotenv/shell/json',
      'nspm get "Stripe live" -c   # copy a secret, clipboard clears itself',
    ].join('\n'))),
  );

  clear($.main, $.sidebar, h('div', { class: 'settings' }, browser, security, genSection, data, syncSection, dev));
}

async function syncNow(askPassword = false) {
  try {
    let params = {};
    if (askPassword) {
      const password = await dialog({ title: 'Link this device', message: 'Enter the master password of the synced vault. It is needed once to link this device and never leaves your computer.', input: 'password', placeholder: 'Master password of the synced vault', confirm: 'Link & sync' });
      if (password === null) return;
      params = { password };
    }
    await api('sync.now', params);
    toast('Synced');
  } catch (e) {
    if (e.code === 'NEEDS_PASSWORD' && !askPassword) return syncNow(true);
    toast(e.message, { error: true });
  }
  if (S.view === 'settings') renderSettings();
  else refresh();
}

// --- keyboard ---------------------------------------------------------------------------------

function moveSelection(delta) {
  if (!S.entries.length) return;
  const i = S.entries.findIndex((e) => e.id === S.selected);
  const next = S.entries[Math.max(0, Math.min(S.entries.length - 1, (i < 0 ? -1 : i) + delta))];
  select(next.id, { quiet: true });
  $.list.querySelector(`[data-id="${next.id}"]`)?.scrollIntoView({ block: 'nearest' });
}

function onSearchKey(e) {
  if (e.key === 'ArrowDown') (e.preventDefault(), moveSelection(1));
  else if (e.key === 'ArrowUp') (e.preventDefault(), moveSelection(-1));
  else if (e.key === 'Enter') {
    const sel = S.entries.find((x) => x.id === S.selected);
    if (!sel) return;
    if ((e.ctrlKey || e.metaKey) && sel.hasTotp) copyTotp(sel);
    else if (e.shiftKey && sel.username) copy(sel.username, 'Username copied');
    else if (sel.type !== 'note') copySecret(sel);
  } else if (e.key === 'Escape') {
    $.search.value = S.query = '';
    refresh();
  }
}

document.addEventListener('keydown', (e) => {
  if (!$.search || !document.body.contains($.search) || openDialog) return;
  const mod = e.ctrlKey || e.metaKey;
  const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName);
  if (e.key === '/' && !typing) (e.preventDefault(), $.search.focus(), $.search.select());
  else if (mod && e.key.toLowerCase() === 'k') (e.preventDefault(), $.search.focus(), $.search.select());
  else if (mod && e.key.toLowerCase() === 's') (e.preventDefault(), isDirty() || S.isNew ? save() : null);
  else if (mod && e.key.toLowerCase() === 'g') (e.preventDefault(), copy(S.genValue, 'Password copied'), regen());
  else if (mod && e.key.toLowerCase() === 'l') (e.preventDefault(), lock());
  else if (mod && e.key.toLowerCase() === 'n' && !e.shiftKey) (e.preventDefault(), newEntry('login'));
  else if (e.key === 'Escape' && typing && document.activeElement !== $.search) document.activeElement.blur();
});

window.addEventListener('beforeunload', (e) => {
  if (isDirty()) e.preventDefault();
});

// --- live updates -----------------------------------------------------------------------------

function listen() {
  const es = new EventSource('/events');
  es.onmessage = (m) => {
    const evt = JSON.parse(m.data);
    if (evt.type === 'lock') lockedNow();
    else if (evt.type === 'unlock' && S.status?.locked) boot();
    else if (evt.type === 'change' && S.status && !S.status.locked && S.view !== 'settings' && !isDirty()) refresh();
  };
}

// --- boot ------------------------------------------------------------------------------------

async function boot() {
  S.status = await api('status');
  if (!S.status.initialized) return showSetup();
  if (S.status.locked) return showUnlock();
  S.settings = S.status.settings;
  S.gen = { ...DEFAULT_OPTIONS, ...S.settings.generator };
  S.genValue = generate(S.gen);
  // Unlocking always lands on the list, ready to search.
  S.view = 'all';
  S.draft = S.original = null;
  S.isNew = false;
  renderShell();
  await refresh();
  $.search.focus();
}

listen();
boot().catch((e) => e.code !== 'UNAUTHORIZED' && toast(e.message, { error: true }));
