import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { Agent, ping } from '../src/agent/server.js';
import { AgentClient, connect } from '../src/agent/client.js';
import { createSyncServer } from '../src/sync-server/server.js';
import { readJson } from '../src/agent/paths.js';
import { generateTotp } from '../src/core/totp.js';

const KDF = { N: 2 ** 10 };
const tmp = (name) => fs.mkdtempSync(path.join(os.tmpdir(), `nspm-${name}-`));
const agents = [];

async function startAgent() {
  const a = new Agent({ home: tmp('agent'), kdf: KDF });
  await a.start();
  agents.push(a);
  return a;
}

after(async () => {
  for (const a of agents) await a.stop();
});

test('init, unlock, lock and wrong password', async () => {
  const a = await startAgent();
  const c = new AgentClient(readJson(a.p.agent));
  assert.deepEqual((await c.call('status')).initialized, false);
  await c.call('vault.init', { password: 'correct horse battery' });
  assert.equal((await c.call('status')).locked, false);
  await c.call('entries.create', { entry: { url: 'https://github.com', username: 'me', password: 'pw1' } });
  await c.call('vault.lock');
  await assert.rejects(c.call('entries.list'), { code: 'LOCKED' });
  await assert.rejects(c.call('vault.unlock', { password: 'nope' }), { code: 'WRONG_PASSWORD' });
  await c.call('vault.unlock', { password: 'correct horse battery' });
  const { entries, stats } = await c.call('entries.list', { query: 'git' });
  assert.equal(entries.length, 1);
  assert.equal(entries[0].password, undefined, 'list never contains secrets');
  assert.equal(stats.total, 1);
  // The vault file on disk contains no plaintext.
  assert.ok(!fs.readFileSync(a.p.vault, 'utf8').includes('github'));
});

test('http auth: token required, cross-origin and DNS rebinding rejected', async () => {
  const a = await startAgent();
  const url = `http://127.0.0.1:${a.port}/rpc`;
  const body = JSON.stringify({ method: 'status' });
  assert.equal((await fetch(url, { method: 'POST', body })).status, 401);
  assert.equal((await fetch(url, { method: 'POST', body, headers: { authorization: 'Bearer wrong' } })).status, 401);
  const rebind = await new Promise((resolve) => {
    const req = http.request({ host: '127.0.0.1', port: a.port, path: '/rpc', method: 'POST', headers: { host: 'evil.com', authorization: `Bearer ${a.token}` } }, (res) => resolve(res.statusCode));
    req.end(body);
  });
  assert.equal(rebind, 421);
  // One-time UI link -> cookie session.
  const link = a.createUiLink();
  const r = await fetch(link, { redirect: 'manual' });
  assert.equal(r.status, 302);
  const cookie = r.headers.get('set-cookie').split(';')[0];
  assert.match(r.headers.get('set-cookie'), /HttpOnly; SameSite=Strict/);
  assert.equal((await fetch(link, { redirect: 'manual' })).status, 403, 'links are single use');
  const ok = await fetch(url, { method: 'POST', body, headers: { cookie, 'x-nspm': '1' } });
  assert.equal(ok.status, 200);
  assert.equal((await fetch(url, { method: 'POST', body, headers: { cookie } })).status, 401, 'custom header required');
  assert.equal((await fetch(url, { method: 'POST', body, headers: { cookie, 'x-nspm': '1', origin: 'https://evil.com' } })).status, 401);
  const page = await fetch(`http://127.0.0.1:${a.port}/`, { headers: { cookie } });
  assert.equal(page.status, 200);
  assert.match(page.headers.get('content-security-policy'), /script-src 'self'/);
});

test('browser flow: site state, fill guard, capture -> save -> update, policies', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  let st = await a.call('site.state', { url: 'https://accounts.example.com/login' });
  assert.equal(st.site, 'example.com');
  assert.equal(st.logins.length, 0);
  assert.equal(st.policies.save.mode, 'ask');

  let cap = await a.call('site.capture', { url: 'https://accounts.example.com/login', username: 'ann', password: 'pw1' });
  assert.equal(cap.status, 'new');
  const saved = await a.call('site.save', { url: 'https://accounts.example.com/login', username: 'ann', password: 'pw1' });
  assert.equal(saved.action, 'created');
  cap = await a.call('site.capture', { url: 'https://example.com/settings', username: 'ann', password: 'pw2' });
  assert.equal(cap.status, 'update');
  await a.call('site.save', { url: 'https://example.com', password: 'pw2', entryId: cap.entryId });
  const full = await a.call('entries.get', { id: cap.entryId });
  assert.equal(full.entry.password, 'pw2');
  assert.equal(full.entry.history[0].value, 'pw1');

  const filled = await a.call('site.fill', { url: 'https://example.com/login', id: cap.entryId });
  assert.equal(filled.password, 'pw2');
  await assert.rejects(a.call('site.fill', { url: 'https://evil.com/login', id: cap.entryId }), { code: 'FORBIDDEN' });

  await a.call('policy.set', { url: 'https://example.com/login', action: 'autofill', mode: 'auto' });
  st = await a.call('site.state', { url: 'https://example.com/' });
  assert.deepEqual(st.policies.autofill, { mode: 'auto', remembered: true });
  assert.deepEqual((await a.call('policy.list')).policies, [{ site: 'example.com', autofill: 'auto' }]);
  await a.call('policy.clear', { site: 'example.com' });
  assert.deepEqual((await a.call('policy.list')).policies, []);
});

test('totp: entries.get, totp.code and site.fill carry the current code', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  const uri = 'otpauth://totp/Example:ann?secret=JBSWY3DPEHPK3PXP&issuer=Example';
  const { entry } = await a.call('entries.create', { entry: { url: 'https://example.com/login', username: 'ann', password: 'pw', totp: uri } });
  assert.equal(entry.totp, uri);
  await assert.rejects(a.call('entries.create', { entry: { url: 'https://x.com', username: 'x', password: 'y', totp: 'nope!' } }), /TOTP/);

  const got = await a.call('entries.get', { id: entry.id });
  assert.match(got.totp.code, /^\d{6}$/);
  assert.equal(got.totp.period, 30);
  assert.ok(got.totp.expiresAt > Date.now());
  // Deterministic check: the code is the one valid just before it expires.
  assert.equal(got.totp.code, generateTotp(uri, got.totp.expiresAt - 1).code);

  const direct = await a.call('totp.code', { id: entry.id });
  assert.equal(direct.code, generateTotp(uri, direct.expiresAt - 1).code);
  assert.equal((await a.call('entries.get', { id: entry.id })).entry.useCount, 1, 'totp.code counts as a use');

  const filled = await a.call('site.fill', { url: 'https://example.com/', id: entry.id });
  assert.equal(filled.password, 'pw');
  assert.equal(filled.totp.code, generateTotp(uri, filled.totp.expiresAt - 1).code);
  const st = await a.call('site.state', { url: 'https://example.com/' });
  assert.equal(st.logins[0].hasTotp, true);
  assert.equal(st.logins[0].totp, undefined);

  const plain = (await a.call('entries.create', { entry: { url: 'https://plain.com', username: 'p', password: 'q' } })).entry;
  assert.equal((await a.call('entries.get', { id: plain.id })).totp, undefined);
  await assert.rejects(a.call('totp.code', { id: plain.id }), { code: 'NOT_FOUND' });
  assert.equal((await a.call('site.fill', { url: 'https://plain.com/', id: plain.id })).totp, undefined);
  await a.call('vault.lock');
  await assert.rejects(a.call('totp.code', { id: entry.id }), { code: 'LOCKED' });
  // The UI loads the TOTP module straight from the agent.
  const res = await fetch(`${a.origin}/core/totp.js`);
  assert.equal(res.status, 200);
  assert.match(await res.text(), /generateTotpAsync/);
});

test('developer: import .env, resolve references, project secrets', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  const stripe = 'sk_test_' + 'z'.repeat(24);
  const res = await a.call('dev.importEnv', {
    project: 'acme',
    vars: [
      { key: 'PORT', value: '3000' },
      { key: 'STRIPE_KEY', value: stripe },
      { key: 'DB_PASSWORD', value: 'hunter22' },
    ],
  });
  assert.equal(res.created, 2);
  assert.deepEqual(Object.keys(res.refs), ['STRIPE_KEY', 'DB_PASSWORD']);
  const again = await a.call('dev.importEnv', { project: 'acme', vars: [{ key: 'STRIPE_KEY', value: stripe }] });
  assert.equal(again.reused, 1);
  const { values } = await a.call('dev.resolve', { refs: [{ item: 'acme STRIPE_KEY', field: 'secret' }] });
  assert.deepEqual(values, [stripe]);
  const { vars } = await a.call('dev.secrets', { project: 'acme' });
  assert.deepEqual(vars, { STRIPE_KEY: stripe, DB_PASSWORD: 'hunter22' });
  const list = await a.call('entries.list', { type: 'apikey' });
  assert.equal(list.entries[0].service !== undefined, true);
  assert.ok(list.entries.every((e) => e.masked && !e.secret));
});

test('auto-lock after inactivity', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  await a.call('settings.update', { patch: { autoLockMinutes: 1 } });
  a.checkAutoLock(Date.now() + 30_000);
  assert.ok(a.store.unlocked);
  a.checkAutoLock(Date.now() + 61_000);
  assert.ok(!a.store.unlocked);
});

test('change master password', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'first password' });
  await assert.rejects(a.call('vault.changePassword', { current: 'bad', next: 'second password' }));
  await a.call('vault.changePassword', { current: 'first password', next: 'second password' });
  await a.call('vault.lock');
  await assert.rejects(a.call('vault.unlock', { password: 'first password' }));
  a.failures = 0;
  await a.call('vault.unlock', { password: 'second password' });
});

test('import chrome csv skips duplicates', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  const text = 'name,url,username,password\nGitHub,https://github.com/,me,pw\nX,https://x.com,a,b\n';
  assert.equal((await a.call('import', { text, filename: 'Chrome Passwords.csv' })).imported, 2);
  const again = await a.call('import', { text, filename: 'Chrome Passwords.csv' });
  assert.equal(again.imported, 0);
  assert.equal(again.duplicates, 2);
  const exp = await a.call('export', { format: 'csv' });
  assert.match(exp.text, /github\.com/);
});

test('sync: paid gate, two devices converge, password change propagates', async () => {
  const dir = tmp('sync');
  const server = createSyncServer({ dir, adminToken: 'admin' });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const free = server.store.upsertAccount({ email: 'free@x.io', months: 0 });
    const pro = server.store.upsertAccount({ email: 'pro@x.io', months: 12 });

    const A = await startAgent();
    const B = await startAgent();
    await A.call('vault.init', { password: 'shared master pw' });
    await B.call('vault.init', { password: 'shared master pw' });

    await assert.rejects(A.call('sync.configure', { url: base, token: free.token }), { code: 'PAYMENT_REQUIRED' });
    assert.equal((await A.call('sync.status')).enabled, false, 'failed setup leaves sync off');

    const e1 = (await A.call('entries.create', { entry: { url: 'https://a.com', username: 'u', password: 'p1' } })).entry;
    await A.call('sync.configure', { url: base, token: pro.token });
    // B already has its own local vault: linking needs the master password once.
    await B.call('entries.create', { entry: { url: 'https://b.com', username: 'v', password: 'q1' } });
    await assert.rejects(B.call('sync.configure', { url: base, token: pro.token }), { code: 'NEEDS_PASSWORD' });
    await B.call('sync.now', { password: 'shared master pw' });
    assert.equal((await B.call('entries.list')).entries.length, 2);
    await A.call('sync.now');
    assert.equal((await A.call('entries.list')).entries.length, 2);

    // Concurrent edits converge; no password is lost.
    await A.call('entries.update', { id: e1.id, patch: { password: 'p2-from-A' } });
    await new Promise((r) => setTimeout(r, 5));
    await B.call('entries.update', { id: e1.id, patch: { password: 'p3-from-B' } });
    await A.call('sync.now');
    await B.call('sync.now');
    await A.call('sync.now');
    const ea = (await A.call('entries.get', { id: e1.id })).entry;
    const eb = (await B.call('entries.get', { id: e1.id })).entry;
    assert.equal(ea.password, 'p3-from-B');
    assert.equal(eb.password, 'p3-from-B');
    assert.ok(ea.history.some((h) => h.value === 'p2-from-A'));

    // The server only holds ciphertext.
    const stored = fs.readFileSync(path.join(dir, 'vaults', fs.readdirSync(path.join(dir, 'vaults'))[0]), 'utf8');
    assert.ok(!stored.includes('a.com') && !stored.includes('p3-from-B'));

    // Password change on A reaches B: B must use the new password after locking.
    await A.call('vault.changePassword', { current: 'shared master pw', next: 'brand new master' });
    await A.call('sync.now');
    await B.call('sync.now');
    await B.call('vault.lock');
    await B.call('vault.unlock', { password: 'brand new master' });
    assert.equal((await B.call('entries.list')).entries.length, 2);
  } finally {
    server.close();
  }
});

test('unlock verifies the password even when another client already unlocked', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  assert.ok(a.store.unlocked);
  await assert.rejects(a.call('vault.unlock', { password: 'nope' }), { code: 'WRONG_PASSWORD' });
  assert.equal(a.failures, 1, 'back-off applies');
  assert.ok(a.store.unlocked, 'a wrong password does not lock the vault');
  a.failures = 0;
  await a.call('vault.unlock', { password: 'correct horse battery' });
  assert.equal(a.failures, 0);
});

test('corrupted vault.nspm falls back to the backup and repairs the main file', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  await a.call('entries.create', { entry: { url: 'https://github.com', username: 'me', password: 'pw1' } });
  await a.call('entries.create', { entry: { url: 'https://gitlab.com', username: 'me', password: 'pw2' } });
  await a.call('vault.lock');
  const good = fs.readFileSync(a.p.vault, 'utf8');
  const errors = [];
  const orig = console.error;
  console.error = (...args) => errors.push(args.join(' '));
  try {
    fs.writeFileSync(a.p.vault, good.slice(0, 100)); // truncated write
    await assert.rejects(a.call('vault.unlock', { password: 'nope' }), { code: 'WRONG_PASSWORD' }, 'wrong password is still reported as such');
    a.failures = 0;
    await a.call('vault.unlock', { password: 'correct horse battery' });
    assert.equal((await a.call('entries.list')).entries.length, 1, 'the backup is one save behind');
    assert.ok(errors.some((l) => /backup/.test(l)), 'logs that the backup was used');
    assert.equal(JSON.parse(fs.readFileSync(a.p.vault, 'utf8')).format, 'nspm-vault', 'main file written back');
    assert.equal(JSON.parse(fs.readFileSync(a.p.backup, 'utf8')).format, 'nspm-vault', 'the good backup was not overwritten with the broken file');
    await a.call('vault.lock');
    errors.length = 0;
    await a.call('vault.unlock', { password: 'correct horse battery' });
    assert.equal(errors.length, 0, 'no fallback needed any more');
    await a.call('vault.lock');
    fs.writeFileSync(a.p.vault, '{"format":"something-else"}');
    fs.writeFileSync(a.p.backup, 'garbage');
    await assert.rejects(a.call('vault.unlock', { password: 'correct horse battery' }), /unreadable.*backup/);
  } finally {
    console.error = orig;
    fs.writeFileSync(a.p.vault, good);
  }
});

test('sync: periodic timer restarts after disable + configure', async () => {
  const fetchImpl = async () => new Response(JSON.stringify({ plan: 'pro', email: 'pro@x.io' }), { status: 200 });
  const a = new Agent({ home: tmp('agent'), kdf: KDF, fetchImpl, syncIntervalMs: 60_000 });
  await a.start();
  agents.push(a);
  assert.ok(a.sync.timer);
  a.sync.disable();
  assert.equal(a.sync.timer, null);
  assert.doesNotThrow(() => a.sync.auto(), 'auto() is safe without a timer');
  await a.sync.configure({ url: 'http://localhost:1', token: 't' });
  assert.ok(a.sync.timer, 'background sync is back');
  assert.equal(a.sync.intervalMs, 60_000);
});

test('two agents racing for the same home: the second one bows out', async () => {
  const a = await startAgent();
  const b = new Agent({ home: a.p.home, kdf: KDF });
  await assert.rejects(b.start(), { code: 'AGENT_EXISTS' });
  assert.equal(readJson(a.p.agent).token, a.token, 'agent.json still names the first agent');
  assert.ok(await ping(readJson(a.p.agent)));
  assert.equal(b.server.listening, false);
});

test('connect() replaces an agent running an older version and rotates a big log', async () => {
  const home = tmp('stale');
  // A fake "old" agent: answers /health with another version and dies on SIGTERM.
  const script = `
    const http = require('node:http'); const fs = require('node:fs'); const path = require('node:path');
    const s = http.createServer((req, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify({ ok: true, version: '0.0.1' })); });
    s.listen(0, '127.0.0.1', () => {
      fs.writeFileSync(path.join(process.argv[1], 'agent.json'), JSON.stringify({ pid: process.pid, port: s.address().port, token: 'old', version: '0.0.1' }));
      process.stdout.write('ready\\n');
    });
    process.on('SIGTERM', () => process.exit(0));
    setInterval(() => {}, 1000);`;
  const old = spawn(process.execPath, ['-e', script, home], { stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((r) => old.stdout.once('data', r));
  const oldInfo = readJson(path.join(home, 'agent.json'));
  assert.ok(await ping(oldInfo));
  fs.writeFileSync(path.join(home, 'agent.log'), 'x'.repeat(1024 * 1024 + 1));
  await assert.rejects(connect({ home, autostart: false }), { code: 'AGENT_STALE' });
  assert.ok(await ping(oldInfo), 'autostart:false does not kill anything');
  const client = await connect({ home, timeoutMs: 20000 });
  try {
    assert.ok(!(await ping(oldInfo)), 'old agent was stopped');
    assert.notEqual(client.info.pid, oldInfo.pid);
    assert.equal((await client.call('status')).version, readJson(path.resolve('package.json')).version);
    assert.ok(fs.existsSync(path.join(home, 'agent.log.1')), 'big log rotated');
    assert.ok(fs.statSync(path.join(home, 'agent.log')).size < 10_000);
  } finally {
    process.kill(client.info.pid, 'SIGTERM');
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline && (await ping(client.info))) await new Promise((r) => setTimeout(r, 100));
  }
});

test('entries.get still opens an entry whose stored TOTP cannot be computed', async () => {
  const a = await startAgent();
  await a.call('vault.init', { password: 'correct horse battery' });
  const { entry } = await a.call('entries.create', { entry: { url: 'https://github.com', username: 'me', password: 'pw1', totp: 'JBSWY3DPEHPK3PXP' } });
  assert.match((await a.call('entries.get', { id: entry.id })).totp.code, /^\d{6}$/);
  // Something another device wrote that this version cannot parse (bypasses normalisation, like a sync merge).
  a.store.data.entries[entry.id].totp = 'otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1';
  const r = await a.call('entries.get', { id: entry.id });
  assert.equal(r.entry.id, entry.id);
  assert.equal(r.totp, undefined);
  await assert.rejects(a.call('totp.code', { id: entry.id }), { code: 'BAD_TOTP' });
  // Fixing it from the editor works.
  await a.call('entries.update', { id: entry.id, patch: { totp: '' } });
  assert.equal((await a.call('entries.get', { id: entry.id })).entry.totp, '');
});
