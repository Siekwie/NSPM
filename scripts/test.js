#!/usr/bin/env node
// Cross-platform `npm test`: `node --test test/*.test.js` relies on the shell to expand the
// glob, which cmd.exe and PowerShell do not do. Resolve the file list here instead.
//   node scripts/test.js        unit + integration tests (test/*.test.js)
//   node scripts/test.js e2e    end-to-end tests (test/e2e/*.test.js), one file at a time
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const e2e = process.argv[2] === 'e2e';
const dir = path.join(ROOT, 'test', e2e ? 'e2e' : '');
const files = fs
  .readdirSync(dir)
  .filter((f) => f.endsWith('.test.js'))
  .sort()
  .map((f) => path.join(dir, f));
if (!files.length) {
  console.error(`No test files in ${dir}`);
  process.exit(1);
}
const flags = e2e ? ['--test', '--test-concurrency=1'] : ['--test'];
const r = spawnSync(process.execPath, [...flags, ...process.argv.slice(e2e ? 3 : 2), ...files], { cwd: ROOT, stdio: 'inherit' });
process.exit(r.status ?? 1);
