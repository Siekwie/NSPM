import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { encodeMessage, createDecoder } from '../src/native/host.js';
import { hostManifest, installNativeHost, EXTENSION_ID } from '../src/native/install.js';

test('native messaging codec handles split and batched chunks', () => {
  const got = [];
  const feed = createDecoder((m) => got.push(m));
  const a = encodeMessage({ id: 1, method: 'status' });
  const b = encodeMessage({ id: 2, text: 'ü'.repeat(1000) });
  const all = Buffer.concat([a, b]);
  feed(all.subarray(0, 3));
  feed(all.subarray(3, a.length + 10));
  feed(all.subarray(a.length + 10));
  assert.deepEqual(got.map((m) => m.id), [1, 2]);
  assert.equal(got[1].text.length, 1000);
});

test('host manifest only allows our extension', () => {
  const m = hostManifest('/x/launcher.sh');
  assert.equal(m.name, 'com.nspm.agent');
  assert.deepEqual(m.allowed_origins, [`chrome-extension://${EXTENSION_ID}/`]);
});

test('extension id matches the key in manifest.json', async () => {
  const crypto = await import('node:crypto');
  const manifest = JSON.parse(fs.readFileSync(new URL('../extension/manifest.json', import.meta.url)));
  const hash = crypto.createHash('sha256').update(Buffer.from(manifest.key, 'base64')).digest('hex').slice(0, 32);
  const id = [...hash].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join('');
  assert.equal(id, EXTENSION_ID);
});

test('install writes manifest + launcher into custom profiles', { skip: process.platform === 'win32' }, () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'nspm-inst-'));
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nspm-prof-'));
  const res = installNativeHost({ home, profileDirs: [profile], browsers: ['none'], extensionIds: ['abcdefghijklmnopabcdefghijklmnop'] });
  const m = JSON.parse(fs.readFileSync(path.join(profile, 'NativeMessagingHosts', 'com.nspm.agent.json'), 'utf8'));
  assert.equal(m.path, res.launcher);
  assert.equal(m.allowed_origins.length, 2);
  assert.ok(fs.statSync(res.launcher).mode & 0o100, 'launcher is executable');
});

test('extension/lib copies are in sync with src/core', async () => {
  const { execFileSync } = await import('node:child_process');
  execFileSync(process.execPath, [new URL('../scripts/build-extension.js', import.meta.url).pathname, '--check']);
});
