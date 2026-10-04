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
