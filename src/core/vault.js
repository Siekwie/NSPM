// The decrypted vault model and all operations on it. Pure functions over plain JSON so the
// same logic works in the agent, in tests and for sync merges.

import { siteKey, urlMatches, normalizeLoginUrl, displayHost, parseUrl, isUnsafeScheme } from './domain.js';
import { detectSecret, toEnvName, maskSecret } from './secrets.js';
import { searchEntries } from './search.js';
import { DEFAULT_OPTIONS as GENERATOR_DEFAULTS } from './generator.js';
import { parseOtpAuth, generateTotp, isOtpAuthUri } from './totp.js';

export const ENTRY_TYPES = ['login', 'apikey', 'note'];
export const ACTIONS = ['autofill', 'save', 'generate'];
// ask: prompt every time · auto: do it without asking · manual: never prompt, only on explicit request
export const MODES = ['ask', 'auto', 'manual'];
export const TRASH_DAYS = 30;
const HISTORY_LIMIT = 20;

export const DEFAULT_SETTINGS = Object.freeze({
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  matchMode: 'site', // 'site' | 'host'
  generator: { ...GENERATOR_DEFAULTS },
  defaults: { autofill: 'ask', save: 'ask', generate: 'ask' },
});

export function emptyVault() {
  return { version: 1, entries: {}, policies: {}, settings: { ...structuredClone(DEFAULT_SETTINGS), updatedAt: 0 } };
}

export function newId() {
  return globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 20);
}

const str = (v, max = 10000) => (v == null ? '' : String(v)).slice(0, max);
const list = (v) => (Array.isArray(v) ? v : v == null || v === '' ? [] : [v]).map((x) => str(x, 2048).trim()).filter(Boolean);

function normalizeFields(fields) {
  if (!Array.isArray(fields)) return [];
  return fields
    .filter((f) => f && (f.name || f.value))
    .map((f) => ({ name: str(f.name, 200).trim() || 'Field', value: str(f.value), hidden: !!f.hidden }));
}

function normalizeTags(tags) {
  if (typeof tags === 'string') tags = tags.split(/[,\s]+/);
  return [...new Set(list(tags).map((t) => t.toLowerCase().replace(/^#/, '')))];
}

function normalizeTotp(v) {
  const raw = str(v, 4000).trim();
  if (!raw) return '';
  let parsed;
  try {
    parsed = parseOtpAuth(raw);
  } catch (e) {
    throw new Error(`Two-factor (TOTP) setup is not valid: ${e.message}`);
  }
  return isOtpAuthUri(raw) ? raw : parsed.secret;
}

/** Build a clean entry from user input, filling in smart defaults. */
export function buildEntry(input = {}, now = Date.now()) {
  const type = ENTRY_TYPES.includes(input.type) ? input.type : input.secret != null && input.password == null ? 'apikey' : 'login';
  const e = {
    id: input.id || newId(),
    type,
    title: str(input.title, 300).trim(),
    // javascript:/data: are dropped for every type: the UI renders urls[0] as a link.
    urls: list(input.urls ?? input.url).filter((u) => !isUnsafeScheme(u)),
    notes: str(input.notes, 100000),
    tags: normalizeTags(input.tags),
    fields: normalizeFields(input.fields),
    favorite: !!input.favorite,
    history: [],
    createdAt: input.createdAt || now,
    updatedAt: now,
    usedAt: input.usedAt || 0,
    useCount: input.useCount || 0,
  };
  if (type === 'login') {
    e.username = str(input.username, 1000).trim();
    e.password = str(input.password, 10000);
    e.urls = e.urls.map((u) => (parseUrl(u) ? normalizeLoginUrl(u) : u));
    if (!e.title) e.title = displayHost(e.urls[0]) || e.username || 'Login';
    // Two-factor secret: the otpauth:// URI as pasted, or a bare secret in canonical base32.
    e.totp = normalizeTotp(input.totp);
  } else if (type === 'apikey') {
    e.secret = str(input.secret, 100000).trim();
    const detected = detectSecret(e.secret);
    e.service = str(input.service, 200).trim() || detected?.service || '';
    e.envName = input.envName ? toEnvName(input.envName) : detected?.env || toEnvName(e.title || e.service || 'API_KEY');
    e.expiresAt = input.expiresAt ? Number(input.expiresAt) || Date.parse(input.expiresAt) || 0 : 0;
    if (!e.title) e.title = e.service || e.envName;
  } else {
    if (!e.title) e.title = e.notes.split('\n')[0].slice(0, 60) || 'Note';
  }
  return e;
}

export function getEntry(data, id) {
  const e = data.entries[id];
  return e && !e.purged ? e : null;
}

export function addEntry(data, input, now = Date.now()) {
  const e = buildEntry({ ...input, id: undefined }, now);
  data.entries[e.id] = e;
  return e;
}

const SECRET_KEYS = { login: 'password', apikey: 'secret' };

export function updateEntry(data, id, patch = {}, now = Date.now()) {
  const old = getEntry(data, id);
  if (!old) throw new Error('Entry not found');
  const merged = { ...old, ...patch, id, type: patch.type || old.type, createdAt: old.createdAt };
  const next = buildEntry(merged, now);
  next.usedAt = old.usedAt;
  next.useCount = old.useCount;
  next.history = [...(old.history || [])];
  const key = SECRET_KEYS[old.type];
  if (key && old[key] && next[key] !== old[key]) {
    next.history.unshift({ value: old[key], changedAt: now });
    next.history = next.history.slice(0, HISTORY_LIMIT);
  }
  // buildEntry drops `deleted`. Editing a trashed entry keeps it in the trash (the UI sends
  // the whole entry back as the patch); only an explicit null/false/0 restores it.
  if (old.deleted && !(patch.deleted === null || patch.deleted === false || patch.deleted === 0)) next.deleted = old.deleted;
  data.entries[id] = next;
  return next;
}

export function touchEntry(data, id, now = Date.now()) {
  const e = getEntry(data, id);
  if (!e) return null;
  // Usage stats are local ranking hints; they deliberately do not bump updatedAt.
  e.usedAt = now;
  e.useCount = (e.useCount || 0) + 1;
  return e;
}

export function deleteEntry(data, id, now = Date.now()) {
  const e = getEntry(data, id);
  if (!e) throw new Error('Entry not found');
  e.deleted = now;
  e.updatedAt = now;
  return e;
}

export function restoreEntry(data, id, now = Date.now()) {
  const e = getEntry(data, id);
  if (!e) throw new Error('Entry not found');
  delete e.deleted;
  e.updatedAt = now;
  return e;
}

/** Permanently drop trashed entries older than TRASH_DAYS (or all trashed when force). */
export function purgeTrash(data, now = Date.now(), force = false) {
  let n = 0;
  for (const [id, e] of Object.entries(data.entries)) {
    if (e.deleted && !e.purged && (force || now - e.deleted > TRASH_DAYS * 86400000)) {
      // Keep a content-free tombstone so other synced devices learn about the deletion.
      data.entries[id] = { id, purged: true, deleted: e.deleted, updatedAt: now };
      n++;
    }
  }
  return n;
}

/** Entry without secret values: safe to list in UIs and send to content scripts. */
export function summarize(e) {
  const s = {
    id: e.id,
    type: e.type,
    title: e.title,
    urls: e.urls,
    host: displayHost(e.urls?.[0]),
    tags: e.tags,
    favorite: e.favorite,
    updatedAt: e.updatedAt,
    createdAt: e.createdAt,
    usedAt: e.usedAt,
    deleted: e.deleted || undefined,
  };
  if (e.type === 'login') {
    s.username = e.username;
    s.hasPassword = !!e.password;
    s.hasTotp = !!e.totp;
  }
  if (e.type === 'apikey') {
    s.service = e.service;
    s.envName = e.envName;
    s.masked = maskSecret(e.secret);
    s.expiresAt = e.expiresAt || 0;
  }
  return s;
}

export function liveEntries(data) {
  return Object.values(data.entries).filter((e) => !e.purged && !e.deleted);
}

export function trashedEntries(data) {
  return Object.values(data.entries).filter((e) => !e.purged && e.deleted);
}

export function search(data, query = '', { type, tag, limit, trash = false } = {}) {
  // Trashed results keep their `deleted` timestamp so clients can show when it happened.
  let pool = trash ? trashedEntries(data) : liveEntries(data);
  if (type) pool = pool.filter((e) => e.type === type);
  if (tag) pool = pool.filter((e) => e.tags?.includes(tag));
  return searchEntries(pool, query, { limit, includeDeleted: trash });
}

/** The current two-factor code of a login, or null when it has none. */
export function totpCode(e, now = Date.now()) {
  if (!e?.totp) return null;
  return generateTotp(parseOtpAuth(e.totp), now);
}

/** Logins that apply to a page URL, best match first. */
export function loginsFor(data, pageUrl) {
  const mode = data.settings?.matchMode || 'site';
  const host = parseUrl(pageUrl)?.hostname;
  return liveEntries(data)
    .filter((e) => e.type === 'login' && e.urls.some((u) => urlMatches(u, pageUrl, mode)))
    .sort((a, b) => {
      // Exact host matches first, then most recently used.
      const ah = a.urls.some((u) => parseUrl(u)?.hostname === host) ? 1 : 0;
      const bh = b.urls.some((u) => parseUrl(u)?.hostname === host) ? 1 : 0;
      return bh - ah || (b.usedAt || 0) - (a.usedAt || 0);
    });
}

/**
 * Given a submitted login form, decide what saving would mean:
 *   'new'     no login for this site + username
 *   'update'  login exists but the password differs (a password change)
 *   'same'    nothing to do
 */
export function classifyCapture(data, { url, username = '', password }) {
  if (!password) return { status: 'same' };
  const logins = loginsFor(data, url);
  const user = String(username).trim().toLowerCase();
  const sameUser = logins.filter((e) => e.username.trim().toLowerCase() === user);
  if (sameUser.some((e) => e.password === password)) return { status: 'same', entryId: sameUser.find((e) => e.password === password).id };
  if (sameUser.length) return { status: 'update', entryId: sameUser[0].id, title: sameUser[0].title };
  // Username unknown but a single password-only login exists (e.g. a username-less change form).
  if (!user && logins.length === 1) {
    if (logins[0].password === password) return { status: 'same', entryId: logins[0].id };
    return { status: 'update', entryId: logins[0].id, title: logins[0].title };
  }
  return { status: 'new' };
}

// --- per-site automation policies -------------------------------------------------------

export function getPolicy(data, site, action) {
  const p = data.policies?.[site]?.[action];
  if (p && MODES.includes(p.mode)) return { mode: p.mode, remembered: true };
  return { mode: data.settings?.defaults?.[action] || 'ask', remembered: false };
}

export function setPolicy(data, site, action, mode, now = Date.now()) {
  if (!site) throw new Error('site required');
  if (!ACTIONS.includes(action)) throw new Error(`Unknown action: ${action}`);
  if (mode !== null && !MODES.includes(mode)) throw new Error(`Unknown mode: ${mode}`);
  data.policies[site] ||= {};
  // mode null = forget the choice (tombstoned for sync).
  data.policies[site][action] = { mode, updatedAt: now };
  return getPolicy(data, site, action);
}

export function listPolicies(data) {
  const out = [];
  for (const [site, actions] of Object.entries(data.policies || {})) {
    const row = { site };
    let any = false;
    for (const a of ACTIONS) {
      if (actions[a]?.mode) {
        row[a] = actions[a].mode;
        any = true;
      }
    }
    if (any) out.push(row);
  }
  return out.sort((a, b) => a.site.localeCompare(b.site));
}

export function policySite(url) {
  return siteKey(url);
}

// --- settings ---------------------------------------------------------------------------

export function getSettings(data) {
  const s = { ...structuredClone(DEFAULT_SETTINGS), ...(data.settings || {}) };
  s.defaults = { ...DEFAULT_SETTINGS.defaults, ...(data.settings?.defaults || {}) };
  s.generator = { ...DEFAULT_SETTINGS.generator, ...(data.settings?.generator || {}) };
  return s;
}

export function updateSettings(data, patch, now = Date.now()) {
  const cur = getSettings(data);
  const next = { ...cur, ...patch, updatedAt: now };
  if (patch.defaults) next.defaults = { ...cur.defaults, ...patch.defaults };
  if (patch.generator) next.generator = { ...cur.generator, ...patch.generator };
  next.autoLockMinutes = Math.max(0, Math.min(24 * 60, Number(next.autoLockMinutes) || 0));
  next.clipboardClearSeconds = Math.max(0, Math.min(600, Number(next.clipboardClearSeconds) || 0));
  for (const a of ACTIONS) if (!MODES.includes(next.defaults[a])) next.defaults[a] = 'ask';
  data.settings = next;
  return next;
}

// --- developer references ---------------------------------------------------------------

const FIELD_ALIASES = { pass: 'password', pw: 'password', user: 'username', login: 'username', key: 'secret', token: 'secret', value: 'secret', otp: 'totp', '2fa': 'totp', code: 'totp', totpsecret: 'totpsecret', otpsecret: 'totpsecret' };

/** Find the entry a reference points at: id, exact title, env var name, then unique fuzzy match. */
export function findByReference(data, item) {
  const live = liveEntries(data);
  const q = String(item).trim();
  const lq = q.toLowerCase();
  return (
    live.find((e) => e.id === q) ||
    live.find((e) => e.title.toLowerCase() === lq) ||
    live.find((e) => e.type === 'apikey' && e.envName === q) ||
    live.find((e) => e.type === 'apikey' && e.envName?.toLowerCase() === lq) ||
    (() => {
      const hits = searchEntries(live, q, { limit: 2 });
      return hits.length === 1 ? hits[0] : null;
    })()
  );
}

export function readField(e, field) {
  const f = (FIELD_ALIASES[field] || field || '').toLowerCase();
  if (!f) return e.type === 'apikey' ? e.secret : e.type === 'login' ? e.password : e.notes;
  if (f === 'password') return e.type === 'apikey' ? e.secret : e.password;
  if (f === 'secret') return e.type === 'login' ? e.password : e.secret;
  if (f === 'username') return e.username ?? '';
  if (f === 'url') return e.urls?.[0] ?? '';
  if (f === 'notes') return e.notes ?? '';
  if (f === 'title') return e.title;
  if (f === 'env' || f === 'envname') return e.envName ?? '';
  if (f === 'totp' || f === 'totpsecret') {
    if (!e.totp) throw new Error(`Entry "${e.title}" has no two-factor (TOTP) secret`);
    return f === 'totp' ? totpCode(e).code : e.totp;
  }
  const custom = (e.fields || []).find((x) => x.name.toLowerCase() === f);
  if (custom) return custom.value;
  throw new Error(`Entry "${e.title}" has no field "${field}"`);
}

export function resolveReference(data, { item, field }) {
  const e = findByReference(data, item);
  if (!e) throw new Error(`No entry matches "${item}"`);
  return { entry: e, value: readField(e, field) };
}

// --- sync merge ---------------------------------------------------------------------------

/**
 * Merge two vault states (e.g. local and the copy from the sync server).
 * Last writer wins per entry / per policy / for settings; password histories are unioned
 * so a concurrent change on two devices never loses a password.
 */
export function mergeVaults(a, b) {
  const out = emptyVault();
  const ids = new Set([...Object.keys(a.entries || {}), ...Object.keys(b.entries || {})]);
  for (const id of ids) {
    const x = a.entries?.[id];
    const y = b.entries?.[id];
    if (!x || !y) {
      out.entries[id] = structuredClone(x || y);
      continue;
    }
    const [win, lose] = (y.updatedAt || 0) > (x.updatedAt || 0) ? [y, x] : [x, y];
    const merged = structuredClone(win);
    if (!merged.purged) {
      const key = SECRET_KEYS[merged.type];
      const hist = [...(win.history || []), ...(lose.history || [])];
      if (key && lose[key] && lose[key] !== win[key]) hist.push({ value: lose[key], changedAt: lose.updatedAt || 0 });
      const seen = new Set();
      merged.history = hist
        .filter((h) => h.value !== merged[key] && !seen.has(h.value) && seen.add(h.value))
        .sort((p, q) => q.changedAt - p.changedAt)
        .slice(0, HISTORY_LIMIT);
      merged.usedAt = Math.max(x.usedAt || 0, y.usedAt || 0);
      merged.useCount = Math.max(x.useCount || 0, y.useCount || 0);
    }
    out.entries[id] = merged;
  }
  const sites = new Set([...Object.keys(a.policies || {}), ...Object.keys(b.policies || {})]);
  for (const site of sites) {
    const pa = a.policies?.[site] || {};
    const pb = b.policies?.[site] || {};
    out.policies[site] = {};
    for (const act of new Set([...Object.keys(pa), ...Object.keys(pb)])) {
      const x = pa[act];
      const y = pb[act];
      out.policies[site][act] = structuredClone(!x ? y : !y ? x : (y.updatedAt || 0) > (x.updatedAt || 0) ? y : x);
    }
  }
  const sa = a.settings || {};
  const sb = b.settings || {};
  out.settings = structuredClone((sb.updatedAt || 0) > (sa.updatedAt || 0) ? sb : sa);
  return out;
}

/** Cheap structural fingerprint used to skip no-op sync pushes. */
export function vaultFingerprint(data) {
  const parts = [];
  for (const id of Object.keys(data.entries).sort()) parts.push(id + ':' + data.entries[id].updatedAt + ':' + (data.entries[id].history?.length || 0));
  for (const site of Object.keys(data.policies).sort()) {
    for (const [a, p] of Object.entries(data.policies[site])) parts.push(site + a + p.updatedAt);
  }
  parts.push('s' + (data.settings?.updatedAt || 0));
  return parts.join('|');
}

export function stats(data) {
  const live = liveEntries(data);
  const byType = { login: 0, apikey: 0, note: 0 };
  for (const e of live) byType[e.type] = (byType[e.type] || 0) + 1;
  // Reused passwords are a visibility feature: show them, don't bury them in an audit menu.
  const counts = new Map();
  for (const e of live) if (e.type === 'login' && e.password) counts.set(e.password, (counts.get(e.password) || 0) + 1);
  const reused = live.filter((e) => e.type === 'login' && e.password && counts.get(e.password) > 1).map((e) => e.id);
  return { total: live.length, byType, trash: trashedEntries(data).length, reused };
}
