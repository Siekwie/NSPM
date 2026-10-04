import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generate, generatePassphrase, estimateStrength, entropyOf, randomInt } from '../src/core/generator.js';
import { siteOf, siteKey, urlMatches, displayHost, parseUrl, isUnsafeScheme } from '../src/core/domain.js';
import { detectSecret, looksSecret, maskSecret, toEnvName } from '../src/core/secrets.js';
import { parseDotenv, findReferences, substitute, serialize, makeReference } from '../src/core/envfile.js';
import { searchEntries, scoreText } from '../src/core/search.js';
import { importCsv, importJson, parseCsv, exportCsv } from '../src/core/importers.js';
import * as V from '../src/core/vault.js';
import * as C from '../src/core/crypto.js';
import { generateTotp } from '../src/core/totp.js';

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

test('domain: javascript:/data: URLs are rejected, browser pages still parse', () => {
  for (const bad of ['javascript:alert(1)', 'JavaScript:void(0)', 'javascript://example.com/%0aalert(1)', 'data:text/html,hi', ' java\tscript:alert(1)', 'vbscript:x']) {
    assert.ok(isUnsafeScheme(bad), bad);
    assert.equal(parseUrl(bad), null, bad);
    assert.equal(siteKey(bad), '', bad);
  }
  assert.ok(!isUnsafeScheme('https://example.com/?q=javascript:'));
  assert.ok(parseUrl('chrome://extensions') && parseUrl('about:blank') && parseUrl('file:///tmp/x.html'));
  assert.equal(siteKey('about:blank'), '');
  assert.equal(siteKey('file:///tmp/x.html'), '');
  // Never stored on any entry type (the UI renders urls[0] as a link).
  const login = V.buildEntry({ type: 'login', urls: ['javascript:alert(1)', 'https://a.com'], username: 'u', password: 'p' });
  assert.deepEqual(login.urls, ['https://a.com']);
  assert.deepEqual(V.buildEntry({ type: 'note', url: 'data:text/html,x', notes: 'n' }).urls, []);
  assert.deepEqual(V.buildEntry({ type: 'apikey', urls: ['javascript:1'], secret: 'abc' }).urls, []);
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

test('vault: trashed search results keep their deletion date', () => {
  const d = V.emptyVault();
  const e = V.addEntry(d, { url: 'https://github.com', username: 'me', password: 'one' }, 1000);
  V.deleteEntry(d, e.id, 5000);
  const [hit] = V.search(d, 'git', { trash: true });
  assert.equal(hit.deleted, 5000);
  assert.equal(V.summarize(hit).deleted, 5000);
  assert.equal(V.search(d, 'git').length, 0, 'trashed entries stay out of the live list');
  assert.equal(V.search(d, 'nope', { trash: true }).length, 0);
});

test('vault: TOTP is a login field; readField returns the current code', () => {
  const d = V.emptyVault();
  const e = V.addEntry(d, { url: 'https://github.com', username: 'me', password: 'pw', totp: 'jbsw y3dp ehpk 3pxp' });
  assert.equal(e.totp, 'JBSWY3DPEHPK3PXP', 'bare secrets are stored normalised');
  const uri = 'otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8';
  const u = V.updateEntry(d, e.id, { totp: ` ${uri} ` });
  assert.equal(u.totp, uri, 'URIs are stored as typed');
  assert.equal(u.history.length, 0, 'changing the TOTP is not a password change');
  assert.equal(V.summarize(u).hasTotp, true);
  assert.equal(V.summarize(u).totp, undefined, 'summaries never carry the secret');
  const code = V.readField(u, 'totp');
  assert.match(code, /^\d{8}$/);
  assert.equal(code, generateTotp(uri).code);
  assert.equal(V.readField(u, 'otp'), code);
  assert.equal(V.readField(u, 'totpSecret'), uri);
  assert.equal(V.resolveReference(d, { item: 'github.com', field: 'totp' }).value, code);
  assert.throws(() => V.buildEntry({ type: 'login', username: 'x', password: 'y', totp: 'not base32!' }), /Two-factor \(TOTP\) setup is not valid/);
  assert.throws(() => V.buildEntry({ type: 'login', username: 'x', password: 'y', totp: 'otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP' }), /HOTP/);
  const plain = V.addEntry(d, { url: 'https://a.com', username: 'u', password: 'p' });
  assert.equal(plain.totp, '');
  assert.equal(V.summarize(plain).hasTotp, false);
  assert.throws(() => V.readField(plain, 'totp'), /no two-factor/);
  assert.equal(V.updateEntry(d, e.id, { totp: '' }).totp, '', 'empty clears it');
});

test('vault: editing a trashed entry keeps it in the trash unless explicitly restored', () => {
  const d = V.emptyVault();
  const e = V.addEntry(d, { url: 'https://github.com', username: 'me', password: 'one' });
  V.deleteEntry(d, e.id);
  const full = { ...V.getEntry(d, e.id), notes: 'edited' }; // the UI sends the whole entry back
  V.updateEntry(d, e.id, full);
  assert.ok(d.entries[e.id].deleted, 'patch with deleted set keeps it deleted');
  V.updateEntry(d, e.id, { notes: 'again' });
  assert.ok(d.entries[e.id].deleted, 'patch without deleted keeps it deleted');
  assert.equal(V.liveEntries(d).length, 0);
  V.updateEntry(d, e.id, { deleted: null });
  assert.equal(d.entries[e.id].deleted, undefined, 'explicit null restores');
  V.deleteEntry(d, e.id);
  V.updateEntry(d, e.id, { deleted: false });
  assert.equal(V.liveEntries(d).length, 1, 'explicit false restores');
});

test('vault: tombstones never crash list / search / summarize / fingerprint / stats', () => {
  const d = V.emptyVault();
  const gone = V.addEntry(d, { url: 'https://gone.com', username: 'g', password: 'x' }, 1000);
  V.addEntry(d, { url: 'https://kept.com', username: 'k', password: 'y' }, 1000);
  V.deleteEntry(d, gone.id, 1000);
  assert.equal(V.purgeTrash(d, 1000 + V.TRASH_DAYS * 86400000 + 1), 1);
  assert.deepEqual(Object.keys(d.entries[gone.id]).sort(), ['deleted', 'id', 'purged', 'updatedAt']);
  assert.equal(V.search(d, '').length, 1);
  assert.equal(V.search(d, 'gone').length, 0);
  assert.equal(V.search(d, '', { trash: true }).length, 0);
  assert.equal(V.search(d, '', { tag: 'x' }).length, 0);
  assert.equal(V.loginsFor(d, 'https://gone.com').length, 0);
  assert.equal(V.stats(d).total, 1);
  assert.equal(V.stats(d).trash, 0);
  assert.ok(!V.findByReference(d, 'gone'));
  assert.doesNotThrow(() => V.summarize(d.entries[gone.id]));
  assert.match(V.vaultFingerprint(d), new RegExp(gone.id));
  const m = V.mergeVaults(d, structuredClone(d));
  assert.ok(m.entries[gone.id].purged);
  assert.equal(V.search(m, '').length, 1);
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
  // KeePass CSV export headers; 1Password's NotesPlain / Website.
  const kp = importCsv('"Account","Login Name","Password","Web Site","Comments"\n"GitHub","me","pw","https://github.com/","hi there"\n');
  assert.equal(kp.format, 'keepass');
  assert.deepEqual(kp.entries[0], { type: 'login', title: 'GitHub', urls: ['https://github.com/'], username: 'me', password: 'pw', notes: 'hi there', tags: '' });
  const op = importCsv('Title,Website,Username,Password,NotesPlain\nA,https://a.com,u,p,note\n');
  assert.equal(op.format, '1password');
  assert.equal(op.entries[0].notes, 'note');
  assert.equal(op.entries[0].urls[0], 'https://a.com');
  const bw = importJson(JSON.stringify({ folders: [{ id: 'f', name: 'Work' }], items: [{ type: 1, name: 'A', folderId: 'f', login: { username: 'u', password: 'p', uris: [{ uri: 'https://a.com' }] } }] }));
  assert.equal(bw.entries[0].tags[0], 'Work');
  const d = V.emptyVault();
  V.addEntry(d, r.entries[0]);
  assert.deepEqual(parseCsv(exportCsv(V.liveEntries(d)))[1].slice(2, 4), ['me', 'p"w']);
});

test('importers: TOTP columns land in the totp field, unparseable ones stay in the notes', () => {
  const uri = 'otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&issuer=GitHub';
  const bwCsv = importCsv(`folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,0,login,GitHub,hi,,0,https://github.com,me,pw,${uri}\n,0,login,Old,,,0,https://old.com,me,pw,otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=3\n`);
  assert.equal(bwCsv.format, 'bitwarden');
  assert.equal(bwCsv.entries[0].totp, uri);
  assert.equal(bwCsv.entries[0].notes, 'hi');
  assert.equal(bwCsv.entries[1].totp, undefined);
  assert.match(bwCsv.entries[1].notes, /^TOTP: otpauth:\/\/hotp/);
  const bwJson = importJson(JSON.stringify({ items: [{ type: 1, name: 'A', notes: 'n', login: { username: 'u', password: 'p', totp: 'JBSWY3DPEHPK3PXP', uris: [] } }] }));
  assert.equal(bwJson.entries[0].totp, 'JBSWY3DPEHPK3PXP');
  assert.equal(bwJson.entries[0].notes, 'n');
  // Our own export round-trips the field through JSON and CSV.
  const d = V.emptyVault();
  for (const input of bwCsv.entries) V.addEntry(d, input);
  const back = importJson(JSON.stringify({ format: 'nspm-export', entries: V.liveEntries(d) }));
  assert.equal(back.entries[0].totp, uri);
  const csv = importCsv(exportCsv(V.liveEntries(d)));
  assert.equal(csv.entries[0].totp, uri);
  assert.equal(csv.entries[1].totp, undefined);
  assert.equal(V.summarize(V.addEntry(V.emptyVault(), back.entries[0])).hasTotp, true);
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
