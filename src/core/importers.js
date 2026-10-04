// Import from the formats people actually have lying around: the CSV that Chrome / Brave /
// Edge export, Bitwarden, 1Password, LastPass, Firefox CSVs, and our own JSON export.

import { parseOtpAuth } from './totp.js';

export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  const s = String(text).replace(/^﻿/, '');
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c === '"') {
        if (s[i + 1] === '"') {
          field += '"';
          i++;
        } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') {
      row.push(field);
      field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else field += c;
  }
  if (field || row.length) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((f) => f.trim() !== ''));
}

export function toCsv(rows) {
  return rows.map((r) => r.map((f) => (/[",\n\r]/.test(f ?? '') ? '"' + String(f).replace(/"/g, '""') + '"' : f ?? '')).join(',')).join('\n') + '\n';
}

// Header aliases per field, lower-case. First match wins.
// KeePass: Account, Login Name, Password, Web Site, Comments · 1Password: Title, Website, Username, Password, Notes/NotesPlain
const COLUMNS = {
  title: ['name', 'title', 'item name', 'account'],
  url: ['url', 'login_uri', 'website', 'web site', 'origin', 'login url', 'hostname'],
  username: ['username', 'login_username', 'user', 'login', 'email', 'login name'],
  password: ['password', 'login_password', 'pass'],
  notes: ['note', 'notes', 'notesplain', 'extra', 'comments'],
  tags: ['folder', 'grouping', 'tags', 'group', 'category'],
  totp: ['login_totp', 'totp', 'otpauth', 'one-time password'],
  type: ['type'],
};

/**
 * A TOTP value from an export becomes the entry's `totp` field. Something we cannot parse
 * (a counter-based HOTP URI, a mangled secret) is kept in the notes so nothing is lost.
 */
function withTotp(notes, totp) {
  const t = String(totp || '').trim();
  if (!t) return { notes };
  try {
    parseOtpAuth(t);
    return { notes, totp: t };
  } catch {
    return { notes: [notes, `TOTP: ${t}`].filter(Boolean).join('\n') };
  }
}

/** Convert a password-manager CSV export to entry inputs. Returns { entries, skipped, format }. */
export function importCsv(text) {
  const rows = parseCsv(text);
  if (!rows.length) return { entries: [], skipped: 0, format: 'empty' };
  const header = rows[0].map((h) => h.trim().toLowerCase());
  const col = {};
  for (const [field, names] of Object.entries(COLUMNS)) {
    const idx = names.map((n) => header.indexOf(n)).find((i) => i >= 0);
    if (idx !== undefined) col[field] = idx;
  }
  if (col.password === undefined && col.url === undefined) throw new Error('Unrecognised CSV: expected a header with url / username / password columns');
  const format = header.includes('login_uri') ? 'bitwarden' : header.includes('grouping') ? 'lastpass' : header.includes('httprealm') ? 'firefox' : header.includes('web site') ? 'keepass' : header.includes('notesplain') ? '1password' : 'chrome';
  const entries = [];
  let skipped = 0;
  for (const r of rows.slice(1)) {
    const get = (f) => (col[f] === undefined ? '' : (r[col[f]] ?? '').trim());
    const url = get('url');
    const password = col.password === undefined ? '' : r[col.password] ?? '';
    const type = get('type').toLowerCase();
    if (type === 'note' || type === 'securenote' || (url === 'http://sn' && !password)) {
      entries.push({ type: 'note', title: get('title'), notes: get('notes'), tags: get('tags') });
      continue;
    }
    if (!password && !get('username')) {
      skipped++;
      continue;
    }
    entries.push({ type: 'login', title: get('title'), urls: url ? [url] : [], username: get('username'), password, tags: get('tags').replace(/[\\/]/g, ','), ...withTotp(get('notes'), get('totp')) });
  }
  return { entries, skipped, format };
}

/** Import our own JSON export or a Bitwarden JSON export. */
export function importJson(text) {
  const j = JSON.parse(text);
  if (j && j.format === 'nspm-export' && Array.isArray(j.entries)) return { entries: j.entries, skipped: 0, format: 'nspm' };
  if (j && Array.isArray(j.items)) {
    const folders = Object.fromEntries((j.folders || []).map((f) => [f.id, f.name]));
    const entries = [];
    let skipped = 0;
    for (const it of j.items) {
      const tags = it.folderId && folders[it.folderId] ? [folders[it.folderId]] : [];
      const fields = (it.fields || []).map((f) => ({ name: f.name, value: f.value ?? '', hidden: f.type === 1 }));
      if (it.type === 1 && it.login) {
        entries.push({
          type: 'login',
          title: it.name,
          urls: (it.login.uris || []).map((u) => u.uri).filter(Boolean),
          username: it.login.username || '',
          password: it.login.password || '',
          ...withTotp(it.notes || '', it.login.totp),
          tags,
          fields,
          favorite: !!it.favorite,
        });
      } else if (it.type === 2) entries.push({ type: 'note', title: it.name, notes: it.notes || '', tags, fields, favorite: !!it.favorite });
      else skipped++;
    }
    return { entries, skipped, format: 'bitwarden' };
  }
  throw new Error('Unrecognised JSON export');
}

export function importAny(text, filename = '') {
  const t = String(text).trim();
  if (/\.json$/i.test(filename) || t.startsWith('{')) return importJson(t);
  return importCsv(t);
}

/** Chrome-compatible CSV export (so leaving is as easy as arriving). */
export function exportCsv(entries) {
  const rows = [['name', 'url', 'username', 'password', 'note', 'totp']];
  for (const e of entries) if (e.type === 'login') rows.push([e.title, e.urls[0] || '', e.username, e.password, e.notes, e.totp || '']);
  return toCsv(rows);
}
