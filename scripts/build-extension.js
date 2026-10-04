#!/usr/bin/env node
// Copy the browser-safe core modules into extension/lib so the unpacked extension is
// self-contained. `--check` fails if the copies are stale (used in CI / npm run check).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FILES = ['generator.js', 'wordlist.js', 'secrets.js', 'domain.js'];
const check = process.argv.includes('--check');
let stale = 0;
for (const f of FILES) {
  const src = fs.readFileSync(path.join(ROOT, 'src/core', f), 'utf8');
  const dest = path.join(ROOT, 'extension/lib', f);
  const header = '// Generated from src/core/' + f + ' by scripts/build-extension.js. Do not edit.\n';
  const want = header + src;
  const have = fs.existsSync(dest) ? fs.readFileSync(dest, 'utf8') : '';
  if (have === want) continue;
  stale++;
  if (!check) fs.writeFileSync(dest, want);
}
if (check && stale) {
  console.error(`extension/lib is out of date (${stale} files). Run: npm run build:ext`);
  process.exit(1);
}
console.log(check ? 'extension/lib is up to date' : `extension/lib: ${stale} file(s) updated`);
