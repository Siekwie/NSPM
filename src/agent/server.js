// The NSPM agent: a small local daemon (like ssh-agent) that holds the unlocked vault,
// auto-locks it, and serves the manager UI plus a JSON-RPC endpoint on 127.0.0.1.
//
// Clients:
//   CLI + browser native-messaging host -> bearer token from agent.json (owner-only file)
//   manager UI in a browser tab         -> one-time link -> HttpOnly SameSite=Strict cookie

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { paths as resolvePaths, ensureHome, writeFileAtomic, readJson, ROOT } from './paths.js';
import { VaultStore } from './store.js';
import { SyncClient } from './sync.js';
import { createMethods, PUBLIC_WHEN_LOCKED, RpcError } from './rpc.js';
import { randomToken, safeEqual } from '../core/crypto.js';
import { getSettings } from '../core/vault.js';

const UI_DIR = path.join(ROOT, 'ui');
const CORE_DIR = path.join(ROOT, 'src', 'core');
// Browser-safe core modules the UI imports directly (generator, secret detection, ...).
const CORE_PUBLIC = new Set(['generator.js', 'wordlist.js', 'secrets.js', 'domain.js', 'envfile.js', 'search.js', 'totp.js']);
const VERSION = readJson(path.join(ROOT, 'package.json'), {}).version || '0.0.0';
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.json': 'application/json' };
// Calls that should not count as "user activity" for auto-lock (background polling).
const PASSIVE = new Set(['status', 'site.state', 'sync.status', 'policy.list']);

export class Agent {
  constructor({ home, port = 0, kdf, fetchImpl, syncIntervalMs } = {}) {
    this.p = resolvePaths(home);
    this.port = port;
    this.version = VERSION;
    this.token = randomToken();
    this.sessions = new Map(); // cookie -> expiry
    this.links = new Map(); // one-time code -> expiry
    this.events = new Set(); // SSE responses
    this.failures = 0;
    this.lastActivity = Date.now();
    this.store = new VaultStore(this.p, { kdf });
    this.sync = new SyncClient(this.store, this.p, { fetchImpl });
    this.methods = createMethods(this);
    this.syncIntervalMs = syncIntervalMs;
    let debounce = null;
    this.store.on('change', () => {
      this.emit({ type: 'change' });
      // Push local changes shortly after they happen (but not the sync's own writes).
      if (this.sync.running) return;
      clearTimeout(debounce);
      debounce = setTimeout(() => this.sync.auto(), 1500);
      debounce.unref?.();
    });
    this.store.on('lock', () => this.emit({ type: 'lock' }));
    this.store.on('unlock', () => {
      this.lastActivity = Date.now();
      this.emit({ type: 'unlock' });
    });
  }

  async start() {
    ensureHome(this.p.home);
    this.server = http.createServer((req, res) => this.handle(req, res).catch((e) => this.fail(res, e)));
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(this.port, '127.0.0.1', resolve);
    });
    this.port = this.server.address().port;
    this.origin = `http://127.0.0.1:${this.port}`;
    // Two clients may have raced to start an agent. If another live agent registered itself
    // meanwhile, it wins and we bow out instead of lingering as an orphan.
    const other = readJson(this.p.agent);
    if (other?.port && other.port !== this.port && other.token !== this.token && (await ping(other))) {
      await new Promise((r) => this.server.close(r));
      throw Object.assign(new Error(`nspm agent already running (pid ${other.pid}, port ${other.port})`), { code: 'AGENT_EXISTS' });
    }
    writeFileAtomic(this.p.agent, JSON.stringify({ pid: process.pid, port: this.port, token: this.token, version: VERSION }));
    this.lockTimer = setInterval(() => this.checkAutoLock(), 10000);
    this.lockTimer.unref?.();
    this.sync.start(this.syncIntervalMs);
    return this;
  }

  async stop() {
    clearInterval(this.lockTimer);
    clearInterval(this.sync.timer);
    for (const res of this.events) res.end();
    this.store.lock();
    await new Promise((r) => this.server?.close(r) ?? r());
    // Only remove agent.json if it still describes us.
    if (readJson(this.p.agent)?.token === this.token) fs.rmSync(this.p.agent, { force: true });
  }

  resetAutoLock() {
    this.lastActivity = Date.now();
  }

  checkAutoLock(now = Date.now()) {
    if (!this.store.unlocked) return;
    const minutes = getSettings(this.store.data).autoLockMinutes;
    if (minutes > 0 && now - this.lastActivity > minutes * 60000) this.store.lock();
  }

  emit(evt) {
    const line = `data: ${JSON.stringify(evt)}\n\n`;
    for (const res of this.events) res.write(line);
  }

  createUiLink() {
    const code = randomToken(24);
    this.links.set(code, Date.now() + 60000);
    return `${this.origin}/open?code=${encodeURIComponent(code)}`;
  }

  /** In-process call (used by tests and the HTTP handler). */
  async call(method, params = {}) {
    const fn = Object.hasOwn(this.methods, method) ? this.methods[method] : null;
    if (!fn) throw new RpcError(`Unknown method: ${method}`, 'NO_METHOD');
    if (!PUBLIC_WHEN_LOCKED.has(method) && !this.store.unlocked) throw new RpcError('Vault is locked', 'LOCKED');
    if (!PASSIVE.has(method)) this.lastActivity = Date.now();
    if (method === 'vault.unlock' && this.failures) {
      // Slow down guessing on top of scrypt's own cost.
      await new Promise((r) => setTimeout(r, Math.min(30000, 500 * 2 ** Math.min(this.failures, 6))));
    }
    try {
      const result = await fn(params || {});
      if (method === 'vault.unlock') this.failures = 0;
      return result;
    } catch (e) {
      if (method === 'vault.unlock' && e.code === 'WRONG_PASSWORD') this.failures++;
      throw e;
    }
  }

  hostAllowed(req) {
    const host = req.headers.host || '';
    return host === `127.0.0.1:${this.port}` || host === `localhost:${this.port}`;
  }

  sessionOf(req) {
    const m = /(?:^|;\s*)nspm_s=([^;]+)/.exec(req.headers.cookie || '');
    if (!m) return null;
    const exp = this.sessions.get(m[1]);
    if (!exp || exp < Date.now()) return null;
    return m[1];
  }

  authorized(req) {
    const auth = req.headers.authorization || '';
    if (auth.startsWith('Bearer ')) return safeEqual(auth.slice(7), this.token);
    if (!this.sessionOf(req)) return false;
    // Cookie auth: require our custom header (forces a CORS preflight we never answer)
    // and, when the browser sends one, our own Origin.
    if (req.headers['x-nspm'] !== '1') return false;
    const origin = req.headers.origin;
    return !origin || origin === this.origin || origin === `http://localhost:${this.port}`;
  }

  async handle(req, res) {
    if (!this.hostAllowed(req)) return this.send(res, 421, { error: 'Misdirected request' });
    const url = new URL(req.url, this.origin);
    if (req.method === 'OPTIONS') return this.send(res, 403, { error: 'Cross-origin requests are not allowed' });

    if (url.pathname === '/health') return this.send(res, 200, { ok: true, version: VERSION });

    if (url.pathname === '/rpc' && req.method === 'POST') {
      if (!this.authorized(req)) return this.send(res, 401, { error: 'Unauthorized', code: 'UNAUTHORIZED' });
      const body = await readBody(req, 20 * 1024 * 1024);
      let msg;
      try {
        msg = JSON.parse(body);
      } catch {
        return this.send(res, 400, { error: 'Invalid JSON' });
      }
      try {
        const result = await this.call(msg.method, msg.params);
        return this.send(res, 200, { result });
      } catch (e) {
        return this.send(res, 200, { error: e.message, code: e.code || 'ERROR' });
      }
    }

    if (url.pathname === '/events') {
      const ok = (req.headers.authorization || '').startsWith('Bearer ') ? safeEqual(req.headers.authorization.slice(7), this.token) : !!this.sessionOf(req);
      if (!ok) return this.send(res, 401, { error: 'Unauthorized' });
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store', connection: 'keep-alive' });
      res.write(`data: ${JSON.stringify({ type: 'hello', locked: !this.store.unlocked })}\n\n`);
      this.events.add(res);
      const ping = setInterval(() => res.write(': ping\n\n'), 25000);
      req.on('close', () => {
        clearInterval(ping);
        this.events.delete(res);
      });
      return;
    }

    if (url.pathname === '/open') {
      const code = url.searchParams.get('code') || '';
      const exp = this.links.get(code);
      this.links.delete(code);
      if (!exp || exp < Date.now()) return this.page(res, 403, 'This link has expired. Run <code>nspm ui</code> or click "Open vault" in the extension again.');
      const sid = randomToken();
      this.sessions.set(sid, Date.now() + 12 * 3600 * 1000);
      res.writeHead(302, { location: '/', 'set-cookie': `nspm_s=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200`, 'cache-control': 'no-store' });
      return res.end();
    }

    if (req.method === 'GET') return this.serveStatic(req, res, url.pathname);
    return this.send(res, 404, { error: 'Not found' });
  }

  serveStatic(req, res, pathname) {
    if (pathname === '/') {
      if (!this.sessionOf(req)) return this.page(res, 401, 'Open the vault with <code>nspm ui</code> or from the browser extension.');
      pathname = '/index.html';
    }
    let file;
    if (pathname.startsWith('/core/')) {
      const name = pathname.slice(6);
      if (!CORE_PUBLIC.has(name)) return this.send(res, 404, { error: 'Not found' });
      file = path.join(CORE_DIR, name);
    } else {
      file = path.join(UI_DIR, path.normalize(pathname).replace(/^(\.\.[/\\])+/, ''));
      if (!file.startsWith(UI_DIR + path.sep)) return this.send(res, 404, { error: 'Not found' });
    }
    if (!fs.existsSync(file) || !fs.statSync(file).isFile()) return this.send(res, 404, { error: 'Not found' });
    res.writeHead(200, {
      'content-type': TYPES[path.extname(file)] || 'application/octet-stream',
      'cache-control': 'no-store',
      'content-security-policy': "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
    });
    fs.createReadStream(file).pipe(res);
  }

  page(res, status, html) {
    res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'" });
    res.end(`<!doctype html><meta charset="utf-8"><title>NSPM</title><body style="font:16px system-ui;display:grid;place-items:center;height:90vh;color:#334"><p>${html}</p>`);
  }

  send(res, status, obj) {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(JSON.stringify(obj));
  }

  fail(res, e) {
    if (!res.headersSent) this.send(res, 500, { error: e.message || 'Internal error' });
    else res.end();
  }
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('Request too large'));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** Run the agent in the foreground until killed. */
export async function runAgent(opts = {}) {
  const p = resolvePaths(opts.home);
  const existing = readJson(p.agent);
  if (existing?.port && (await ping(existing))) {
    if (!opts.quiet) console.error(`nspm agent already running (pid ${existing.pid}, port ${existing.port})`);
    return null;
  }
  const agent = new Agent(opts);
  try {
    await agent.start();
  } catch (e) {
    if (e.code !== 'AGENT_EXISTS') throw e;
    if (!opts.quiet) console.error(e.message);
    return null;
  }
  if (!opts.quiet) console.error(`nspm agent listening on ${agent.origin} (pid ${process.pid})`);
  const shutdown = async () => {
    await agent.stop();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
  return agent;
}

/** The agent's /health JSON ({ ok, version }) or null when nothing answers. */
export async function health(info) {
  try {
    const res = await fetch(`http://127.0.0.1:${info.port}/health`, { signal: AbortSignal.timeout(1500) });
    return res.ok ? await res.json() : null;
  } catch {
    return null;
  }
}

export async function ping(info) {
  return !!(await health(info));
}
