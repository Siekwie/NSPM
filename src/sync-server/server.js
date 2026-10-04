// NSPM Sync server (the paid, optional part).
//
// Zero-knowledge by construction: it stores one opaque, client-encrypted vault file per
// account and an optimistic-concurrency revision number. It never sees a master password,
// a vault key or a plaintext entry. Access requires an account with an active Pro plan.
//
//   GET  /v1/account            -> { email, plan, paidUntil }
//   GET  /v1/vault              -> { rev, file } | 404 when nothing uploaded yet
//   PUT  /v1/vault {file, baseRev} -> { rev } | 409 { rev } when baseRev is stale
//   POST /v1/admin/accounts     (admin token) create account / extend plan

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { writeFileAtomic, readJson } from '../agent/paths.js';

const hash = (t) => crypto.createHash('sha256').update(String(t)).digest('hex');
const MAX_VAULT = 64 * 1024 * 1024;

export class SyncStore {
  constructor(dir) {
    this.dir = path.resolve(dir);
    fs.mkdirSync(path.join(this.dir, 'vaults'), { recursive: true, mode: 0o700 });
    this.file = path.join(this.dir, 'accounts.json');
  }

  accounts() {
    return readJson(this.file, { accounts: {} });
  }

  saveAccounts(db) {
    writeFileAtomic(this.file, JSON.stringify(db, null, 2));
  }

  /** Create an account (or extend an existing one). Returns a fresh API token. */
  upsertAccount({ email, months = 1, plan = 'pro' }) {
    if (!email) throw new Error('email required');
    const db = this.accounts();
    let [id, acct] = Object.entries(db.accounts).find(([, a]) => a.email === email) || [];
    const token = 'nspm_' + crypto.randomBytes(24).toString('base64url');
    const now = Date.now();
    if (!acct) {
      id = crypto.randomUUID();
      acct = { email, createdAt: now, paidUntil: now, tokens: [] };
      db.accounts[id] = acct;
    }
    acct.plan = plan;
    acct.paidUntil = Math.max(acct.paidUntil || 0, now) + Math.round(months * 30.44 * 86400000);
    acct.tokens.push(hash(token));
    this.saveAccounts(db);
    return { id, token, paidUntil: acct.paidUntil };
  }

  byToken(token) {
    if (!token) return null;
    const h = hash(token);
    for (const [id, a] of Object.entries(this.accounts().accounts)) {
      if (a.tokens.some((t) => crypto.timingSafeEqual(Buffer.from(t), Buffer.from(h)))) return { id, ...a };
    }
    return null;
  }

  vaultPath(id) {
    return path.join(this.dir, 'vaults', `${id.replace(/[^a-f0-9-]/g, '')}.json`);
  }

  getVault(id) {
    return readJson(this.vaultPath(id));
  }

  putVault(id, file, baseRev) {
    const cur = this.getVault(id);
    const rev = cur?.rev || 0;
    if (baseRev !== rev) return { conflict: true, rev };
    const next = { rev: rev + 1, updatedAt: Date.now(), file };
    writeFileAtomic(this.vaultPath(id), JSON.stringify(next));
    return { rev: next.rev };
  }
}

export function isActive(acct, now = Date.now()) {
  return acct.plan === 'pro' && (acct.paidUntil || 0) > now;
}

export function createSyncServer({ dir, adminToken = process.env.NSPM_SYNC_ADMIN_TOKEN } = {}) {
  const store = new SyncStore(dir);
  const send = (res, status, obj) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(obj));
  };
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x');
      const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');

      if (url.pathname === '/health') return send(res, 200, { ok: true });

      if (url.pathname === '/v1/admin/accounts' && req.method === 'POST') {
        if (!adminToken || !crypto.timingSafeEqual(Buffer.from(hash(token)), Buffer.from(hash(adminToken)))) return send(res, 401, { error: 'Unauthorized' });
        const body = JSON.parse((await readBody(req, 1e5)) || '{}');
        return send(res, 200, store.upsertAccount(body));
      }

      const acct = store.byToken(token);
      if (!acct) return send(res, 401, { error: 'Unauthorized' });
      const active = isActive(acct);

      if (url.pathname === '/v1/account' && req.method === 'GET') {
        return send(res, active ? 200 : 402, { email: acct.email, plan: active ? 'pro' : 'free', paidUntil: acct.paidUntil, ...(active ? {} : { error: 'NSPM Pro has expired' }) });
      }
      if (url.pathname === '/v1/vault') {
        if (!active) return send(res, 402, { error: 'Sync requires an active NSPM Pro plan' });
        if (req.method === 'GET') {
          const v = store.getVault(acct.id);
          return v ? send(res, 200, { rev: v.rev, file: v.file }) : send(res, 404, { error: 'No vault uploaded yet' });
        }
        if (req.method === 'PUT') {
          const body = JSON.parse(await readBody(req, MAX_VAULT));
          const f = body.file;
          // Refuse anything that is not an encrypted NSPM vault file.
          if (!f || f.format !== 'nspm-vault' || !f.data?.ct || !f.key?.ct || !f.vaultId) return send(res, 400, { error: 'Expected an encrypted nspm vault file' });
          const r = store.putVault(acct.id, f, Number(body.baseRev) || 0);
          return r.conflict ? send(res, 409, { error: 'Conflict', rev: r.rev }) : send(res, 200, { rev: r.rev });
        }
      }
      return send(res, 404, { error: 'Not found' });
    } catch (e) {
      return send(res, 400, { error: e.message });
    }
  });
  server.store = store;
  return server;
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('Payload too large'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
