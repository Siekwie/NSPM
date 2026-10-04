import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generate, generatePassphrase, estimateStrength, entropyOf, randomInt } from '../src/core/generator.js';
import { siteOf, siteKey, urlMatches, displayHost } from '../src/core/domain.js';
import { detectSecret, looksSecret, maskSecret, toEnvName } from '../src/core/secrets.js';
import { parseDotenv, findReferences, substitute, serialize, makeReference } from '../src/core/envfile.js';
import { searchEntries, scoreText } from '../src/core/search.js';
import { importCsv, importJson, parseCsv, exportCsv } from '../src/core/importers.js';
import * as V from '../src/core/vault.js';
import * as C from '../src/core/crypto.js';

const FAST_KDF = { N: 2 ** 10 };

test('generator: length, classes, no ambiguous chars', () => {
  for (let i = 0; i < 200; i++) {
    const p = generate({ length: 16 });
    assert.equal(p.length, 16);
    assert.match(p, /[a-z]/);
    assert.match(p, /[A-Z]/);
    assert.match(p, /[0-9]/);
    assert.match(p, /[^a-zA-Z0-9]/);
    assert.doesNotMatch(p, /[Il1O0o]/);
  }
  assert.match(generate({ symbols: false, length: 30 }), /^[a-zA-Z0-9]{30}$/);
  assert.match(generate({ mode: 'pin', length: 6 }), /^\d{6}$/);
});

test('generator: passphrase and entropy', () => {
  const p = generatePassphrase({ words: 5 });
  assert.equal(p.split('-').length, 5);
  assert.match(p, /\d/);
  assert.ok(entropyOf({ mode: 'passphrase', words: 5 }) > 55);
  assert.ok(entropyOf({ length: 20 }) > 110);
});

test('randomInt is roughly uniform', () => {
  const counts = new Array(6).fill(0);
  for (let i = 0; i < 6000; i++) counts[randomInt(6)]++;
  for (const c of counts) assert.ok(c > 800 && c < 1200, `bucket ${c}`);
});

test('strength estimate flags weak passwords', () => {
  assert.equal(estimateStrength('password').score, 0);
  assert.ok(estimateStrength('Summer2024!').score <= 2);
  assert.equal(estimateStrength(generate({ length: 24 })).score, 4);
});

test('domain matching', () => {
  assert.equal(siteOf('https://gist.github.com/x'), 'github.com');
  assert.equal(siteOf('accounts.google.co.uk'), 'google.co.uk');
  assert.equal(siteOf('foo.github.io'), 'foo.github.io');
  assert.equal(siteKey('http://localhost:3000/login'), 'localhost:3000');
  assert.ok(urlMatches('https://github.com', 'https://gist.github.com/login'));
  assert.ok(!urlMatches('https://github.com', 'https://github.com.evil.io/login'));
  assert.ok(!urlMatches('https://github.com', 'http://github.com/login'), 'no https->http downgrade');
  assert.ok(!urlMatches('https://a.github.io', 'https://b.github.io'));
  assert.ok(!urlMatches('http://localhost:3000', 'http://localhost:4000'));
  assert.equal(displayHost('https://www.example.com/a'), 'example.com');
});

test('secret detection', () => {
  assert.equal(detectSecret('sk_live_' + 'a'.repeat(24)).service, 'Stripe');
  assert.equal(detectSecret('ghp_' + 'A'.repeat(36)).env, 'GITHUB_TOKEN');
  assert.equal(detectSecret('AKIA' + 'B'.repeat(16)).service, 'AWS');
  assert.equal(detectSecret('hello world'), null);
  assert.ok(looksSecret('DB_PASSWORD', 'x'));
  assert.ok(!looksSecret('PORT', '3000'));
  assert.ok(looksSecret('DATABASE_URL', 'postgres://u:p@h/db'));
  assert.equal(toEnvName('Stripe live-key'), 'STRIPE_LIVE_KEY');
  assert.equal(maskSecret('sk_live_abcdefghijklmnop'), 'sk_live_••••••••mnop');
});

test('dotenv + references', async () => {
  const env = parseDotenv('A=1\nexport B="x\\ny" # c\n# comment\nC=\'q\'\nD=nspm://Stripe live/secret');
  assert.deepEqual(env.map((e) => e.key), ['A', 'B', 'C', 'D']);
  assert.equal(env[1].value, 'x\ny');
  assert.deepEqual(findReferences(env[3].value), [{ raw: 'nspm://Stripe live/secret', item: 'Stripe live', field: 'secret' }]);
  const out = await substitute('postgres://app:${nspm://Prod DB/password}@db/app', async (r) => (r.item === 'Prod DB' ? 's3cr3t' : '?'));
  assert.equal(out, 'postgres://app:s3cr3t@db/app');
  assert.equal(serialize({ A: "it's" }, 'shell'), "export A='it'\\''s'\n");
  assert.equal(makeReference('a/b', 'secret'), 'nspm://a%2Fb/secret');
  assert.equal(findReferences(makeReference('a/b', 'secret'))[0].item, 'a/b');
});

test('search ranks title prefix over subsequence and supports multi-term', () => {
  const entries = [
    { id: '1', title: 'GitHub', username: 'work@corp.com', urls: ['https://github.com'] },
    { id: '2', title: 'GitHub', username: 'me@home.net', urls: ['https://github.com'] },
    { id: '3', title: 'Gitea', username: 'x', urls: [] },
    { id: '4', title: 'Grafana Hub', username: 'y', urls: [] },
  ];
  assert.equal(searchEntries(entries, 'github work')[0].id, '1');
  assert.deepEqual(searchEntries(entries, 'gthb').map((e) => e.id).sort(), ['1', '2']);
  assert.ok(scoreText('git', 'github') > scoreText('git', 'legit'));
  assert.equal(searchEntries(entries, 'zzz').length, 0);
});

test('vault: CRUD, history, trash, capture classification', () => {
  const d = V.emptyVault();
  const e = V.addEntry(d, { url: 'https://github.com/login', username: 'me', password: 'one' });
  assert.equal(e.title, 'github.com');
  assert.deepEqual(e.urls, ['https://github.com']);
  assert.equal(V.classifyCapture(d, { url: 'https://github.com/session', username: 'me', password: 'one' }).status, 'same');
  assert.equal(V.classifyCapture(d, { url: 'https://github.com/session', username: 'me', password: 'two' }).status, 'update');
  assert.equal(V.classifyCapture(d, { url: 'https://github.com/session', username: 'other', password: 'two' }).status, 'new');
  assert.equal(V.classifyCapture(d, { url: 'https://gitlab.com', username: 'me', password: 'one' }).status, 'new');
  const u = V.updateEntry(d, e.id, { password: 'two' });
  assert.equal(u.history[0].value, 'one');
  assert.equal(V.loginsFor(d, 'https://github.com/x').length, 1);
  V.deleteEntry(d, e.id);
  assert.equal(V.loginsFor(d, 'https://github.com/x').length, 0);
  assert.equal(V.search(d, '', { trash: true }).length, 1);
  V.restoreEntry(d, e.id);
  assert.equal(V.liveEntries(d).length, 1);
  V.deleteEntry(d, e.id);
  V.purgeTrash(d, Date.now(), true);
  assert.equal(V.getEntry(d, e.id), null);
  assert.ok(d.entries[e.id].purged);
});

test('vault: api keys and references', () => {
  const d = V.emptyVault();
  const k = V.addEntry(d, { type: 'apikey', secret: 'sk_live_' + 'x'.repeat(24), tags: 'acme, billing' });
  assert.equal(k.service, 'Stripe');
  assert.equal(k.envName, 'STRIPE_SECRET_KEY');
  assert.deepEqual(k.tags, ['acme', 'billing']);
  V.addEntry(d, { type: 'login', title: 'Prod DB', username: 'app', password: 'pw', fields: [{ name: 'host', value: 'db.internal' }] });
  assert.equal(V.resolveReference(d, { item: 'STRIPE_SECRET_KEY', field: '' }).value, k.secret);
  assert.equal(V.resolveReference(d, { item: 'prod db', field: 'password' }).value, 'pw');
  assert.equal(V.resolveReference(d, { item: 'Prod DB', field: 'host' }).value, 'db.internal');
  assert.equal(V.resolveReference(d, { item: k.id, field: 'key' }).value, k.secret);
  assert.throws(() => V.resolveReference(d, { item: 'nope', field: '' }));
  assert.equal(V.summarize(k).secret, undefined);
});

test('vault: policies remember per site', () => {
  const d = V.emptyVault();
  assert.deepEqual(V.getPolicy(d, 'github.com', 'autofill'), { mode: 'ask', remembered: false });
  V.setPolicy(d, 'github.com', 'autofill', 'auto');
  assert.deepEqual(V.getPolicy(d, 'github.com', 'autofill'), { mode: 'auto', remembered: true });
  assert.equal(V.getPolicy(d, 'gitlab.com', 'autofill').mode, 'ask');
  V.updateSettings(d, { defaults: { save: 'manual' } });
  assert.equal(V.getPolicy(d, 'x.com', 'save').mode, 'manual');
  assert.deepEqual(V.listPolicies(d), [{ site: 'github.com', autofill: 'auto' }]);
  V.setPolicy(d, 'github.com', 'autofill', null);
  assert.deepEqual(V.listPolicies(d), []);
  assert.throws(() => V.setPolicy(d, 'x.com', 'explode', 'auto'));
});

test('vault: merge is last-writer-wins and keeps password history', () => {
  const base = V.emptyVault();
  const e = V.addEntry(base, { url: 'https://a.com', username: 'u', password: 'p0' }, 1000);
  const a = structuredClone(base);
  const b = structuredClone(base);
  V.updateEntry(a, e.id, { password: 'pA' }, 2000);
  V.updateEntry(b, e.id, { password: 'pB' }, 3000);
  V.addEntry(a, { url: 'https://only-a.com', username: 'x', password: 'y' }, 2500);
  V.setPolicy(b, 'a.com', 'save', 'auto', 4000);
  const m = V.mergeVaults(a, b);
  assert.equal(m.entries[e.id].password, 'pB');
  assert.deepEqual(m.entries[e.id].history.map((h) => h.value).sort(), ['p0', 'pA']);
  assert.equal(Object.keys(m.entries).length, 2);
  assert.equal(m.policies['a.com'].save.mode, 'auto');
  assert.deepEqual(V.mergeVaults(m, m).entries, m.entries);
});

test('importers: chrome csv, bitwarden json, roundtrip', () => {
  const csv = 'name,url,username,password,note\n"Git, Hub",https://github.com/login,me,"p""w",hello\nempty,https://x.com,,,\n';
  const r = importCsv(csv);
  assert.equal(r.entries.length, 1);
  assert.equal(r.skipped, 1);
  assert.equal(r.entries[0].title, 'Git, Hub');
  assert.equal(r.entries[0].password, 'p"w');
  const bw = importJson(JSON.stringify({ folders: [{ id: 'f', name: 'Work' }], items: [{ type: 1, name: 'A', folderId: 'f', login: { username: 'u', password: 'p', uris: [{ uri: 'https://a.com' }] } }] }));
  assert.equal(bw.entries[0].tags[0], 'Work');
  const d = V.emptyVault();
  V.addEntry(d, r.entries[0]);
  assert.deepEqual(parseCsv(exportCsv(V.liveEntries(d)))[1].slice(2, 4), ['me', 'p"w']);
});

test('crypto: encrypt/decrypt roundtrip, wrong password, tamper detection', async () => {
  const { header, dek } = await C.createKeyHeader('correct horse', FAST_KDF);
  const data = V.emptyVault();
  V.addEntry(data, { url: 'https://a.com', username: 'u', password: 'p' });
  const file = C.encryptVault(header, dek, data);
  assert.ok(!JSON.stringify(file).includes('a.com'), 'no plaintext in file');
  const dek2 = await C.unwrapKey(file, 'correct horse');
  assert.deepEqual(C.decryptVault(file, dek2), data);
  await assert.rejects(C.unwrapKey(file, 'wrong'), { code: 'WRONG_PASSWORD' });
  const tampered = structuredClone(file);
  tampered.vaultId = 'other';
  assert.throws(() => C.decryptVault(tampered, dek2));
  // Re-wrapping with a new password keeps the same data key.
  const rewrapped = await C.wrapKey(file.vaultId, dek2, 'new pw', FAST_KDF);
  assert.deepEqual(await C.unwrapKey(rewrapped, 'new pw'), dek2);
});
