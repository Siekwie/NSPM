import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const BIN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'nspm.js');
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'nspm-cli-'));
const work = fs.mkdtempSync(path.join(os.tmpdir(), 'nspm-proj-'));
const env = { ...process.env, NSPM_HOME: home, NO_COLOR: '1' };

function nspm(args, input = '') {
  const r = spawnSync(process.execPath, [BIN, ...args], { env, input, cwd: work, encoding: 'utf8', timeout: 30000 });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

after(() => {
  nspm(['agent', 'stop']);
});

test('cli end to end: init, add, get, ls, developer workflow', () => {
  let r = nspm(['init'], 'my master password\n');
  assert.equal(r.code, 0, r.err);
  assert.match(r.err, /Vault created/);

  r = nspm(['add', 'login', 'https://github.com/login', '-u', 'octo'], 'gh-pass-123\n');
  assert.equal(r.code, 0, r.err);
  const stripe = 'sk_live_' + 'k'.repeat(24);
  r = nspm(['add', 'key', 'STRIPE_SECRET_KEY', '--project', 'shop'], stripe + '\n');
  assert.equal(r.code, 0, r.err);
  assert.match(r.err, /nspm:\/\/shop STRIPE_SECRET_KEY\/secret/);

  r = nspm(['get', 'github']);
  assert.equal(r.out, 'gh-pass-123');
  r = nspm(['get', 'github', 'username']);
  assert.equal(r.out, 'octo');
  r = nspm(['ls', '--type', 'key']);
  assert.match(r.out, /STRIPE_SECRET_KEY/);
  assert.ok(!r.out.includes(stripe), 'ls masks secrets');

  // Move a .env into the vault and run a program with references resolved.
  fs.writeFileSync(path.join(work, '.env'), `PORT=3000\nDB_PASSWORD="s3cret pw"\nOPENAI_API_KEY=sk-proj-${'a'.repeat(30)}\n`);
  r = nspm(['import-env', '.env', '-p', 'shop']);
  assert.equal(r.code, 0, r.err);
  const generated = fs.readFileSync(path.join(work, '.env.nspm'), 'utf8');
  assert.match(generated, /^PORT=3000$/m);
  assert.match(generated, /^DB_PASSWORD=nspm:\/\/shop DB_PASSWORD\/secret$/m);
  assert.ok(!generated.includes('s3cret'), 'no secrets in the committed file');

  r = nspm(['run', '-q', '--', process.execPath, '-e', 'process.stdout.write([process.env.PORT, process.env.DB_PASSWORD, process.env.OPENAI_API_KEY.slice(0, 8)].join("|"))']);
  assert.equal(r.code, 0, r.err);
  assert.equal(r.out, '3000|s3cret pw|sk-proj-');

  r = nspm(['env', '-p', 'shop', '--format', 'json']);
  const vars = JSON.parse(r.out);
  assert.equal(vars.STRIPE_SECRET_KEY, stripe);
  assert.equal(vars.DB_PASSWORD, 's3cret pw');

  r = nspm(['run', '-q', '--', process.execPath, '-e', 'process.exit(7)']);
  assert.equal(r.code, 7, 'exit code is propagated');

  r = nspm(['lock']);
  r = nspm(['get', 'github'], 'my master password\n');
  assert.equal(r.out, 'gh-pass-123', 'locked vault prompts and retries');
  r = nspm(['rm', 'github', '-y']);
  assert.equal(r.code, 0);
  assert.equal(nspm(['get', 'github']).code, 1);
});

test('cli: edit, fav, history, trash and restore', () => {
  let r = nspm(['add', 'login', 'https://example.com/login', '-u', 'alice'], 'first-pw\n');
  assert.equal(r.code, 0, r.err);

  r = nspm(['edit', 'example', '-u', 'bob', '--tag', 'work']);
  assert.equal(r.code, 0, r.err);
  r = nspm(['edit', 'example', '--password'], 'second-pw\n');
  assert.equal(r.code, 0, r.err);
  assert.equal(nspm(['get', 'example']).out, 'second-pw');
  assert.equal(nspm(['get', 'example', 'username']).out, 'bob');
  assert.match(nspm(['ls', '--tag', 'work']).out, /example\.com/);

  r = nspm(['history', 'example']);
  assert.equal(r.code, 0, r.err);
  assert.ok(!r.out.includes('first-pw'), 'history is masked by default');
  assert.match(nspm(['history', 'example', '--show']).out, /first-pw/);

  r = nspm(['fav', 'example']);
  assert.match(r.err, /now a favorite/);
  assert.match(nspm(['fav', 'example']).err, /no longer/);

  r = nspm(['rm', 'example', '-y']);
  assert.equal(r.code, 0, r.err);
  assert.equal(nspm(['get', 'example']).code, 1, 'trashed entries are not live');
  r = nspm(['trash']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /example\.com/);
  assert.ok(!r.out.includes('Invalid Date'), r.out);

  r = nspm(['restore', 'example']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.err, /Restored example\.com/);
  assert.equal(nspm(['get', 'example']).out, 'second-pw');
  assert.ok(!nspm(['trash']).out.includes('example.com'), 'restored entry left the trash');

  nspm(['rm', 'example', '-y']);
  r = nspm(['trash', '--empty', '-y']);
  assert.match(r.err, /Deleted \d+ entr/);
  assert.match(nspm(['trash']).err, /Trash is empty/);
  assert.equal(nspm(['restore', 'example']).code, 1);
});

test('cli: totp codes via nspm totp, nspm get <q> totp and edit --totp', () => {
  let r = nspm(['add', 'login', 'https://2fa.example.com/login', '-u', 'two'], 'pw-2fa\n');
  assert.equal(r.code, 0, r.err);
  assert.equal(nspm(['totp', '2fa.example']).code, 1, 'no secret yet');
  r = nspm(['edit', '2fa.example', '--totp', 'otpauth://totp/Example:two?secret=JBSWY3DPEHPK3PXP&issuer=Example']);
  assert.equal(r.code, 0, r.err);
  r = nspm(['totp', '2fa.example']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.out, /^\d{6}$/);
  assert.match(r.err, /valid for \d+s/);
  assert.match(nspm(['get', '2fa.example', 'totp']).out, /^\d{6}$/);
  assert.equal(nspm(['get', '2fa.example', 'totpSecret']).out, 'otpauth://totp/Example:two?secret=JBSWY3DPEHPK3PXP&issuer=Example');
  assert.match(nspm(['otp', '2fa.example', '--json']).out, /"code":"\d{6}"/);
  assert.equal(nspm(['edit', '2fa.example', '--totp', 'garbage!']).code, 1, 'invalid secrets are refused');
  r = nspm(['edit', '2fa.example', '--totp', '']);
  assert.equal(r.code, 0, r.err);
  assert.equal(nspm(['totp', '2fa.example']).code, 1, 'cleared');
  nspm(['rm', '2fa.example', '-y']);
});

test('cli: piped output is complete and the process exits on its own', () => {
  const r = nspm(['export']);
  assert.equal(r.code, 0, r.err);
  const data = JSON.parse(r.out);
  assert.ok(Array.isArray(data.entries ?? data), 'export is complete JSON');
  const t = Date.now();
  assert.equal(nspm(['gen', '-l', '40']).out.length, 40);
  assert.ok(Date.now() - t < 5000, 'gen exits promptly');
  assert.equal(nspm(['bogus-command']).code, 1);
});

test('cli: agent status and restart', () => {
  let r = nspm(['agent', 'status']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.err, /Agent running\s+pid \d+\s+port \d+\s+version \d/);
  const pid = +r.err.match(/pid (\d+)/)[1];
  r = nspm(['agent', 'restart']);
  assert.equal(r.code, 0, r.err);
  assert.match(r.err, /Agent restarted/);
  r = nspm(['agent', 'status']);
  assert.notEqual(+r.err.match(/pid (\d+)/)[1], pid, 'a new agent process is running');
});
