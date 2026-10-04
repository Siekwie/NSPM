// Generated from src/core/generator.js by scripts/build-extension.js. Do not edit.
// Password and passphrase generation plus a lightweight strength estimate.
// Isomorphic: runs in Node 20+ and in browsers (uses globalThis.crypto).

import { WORDS } from './wordlist.js';

export const CHARSETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!#$%&*+-=?@^_~',
};

// Characters that are easy to confuse when reading a password aloud or on paper.
const AMBIGUOUS = new Set('Il1O0o|`\'"'.split(''));

export const DEFAULT_OPTIONS = Object.freeze({
  mode: 'random', // 'random' | 'passphrase' | 'pin'
  length: 20,
  lower: true,
  upper: true,
  digits: true,
  symbols: true,
  avoidAmbiguous: true,
  words: 5,
  separator: '-',
  capitalize: true,
  appendNumber: true,
});

/** Uniform random integer in [0, max) using rejection sampling (no modulo bias). */
export function randomInt(max) {
  if (!Number.isInteger(max) || max <= 0 || max > 2 ** 32) throw new RangeError('max out of range');
  const limit = Math.floor(2 ** 32 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

function pick(str) {
  return str[randomInt(str.length)];
}

function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function charsetsFor(opts) {
  const strip = (s) => (opts.avoidAmbiguous ? [...s].filter((c) => !AMBIGUOUS.has(c)).join('') : s);
  const sets = [];
  for (const name of ['lower', 'upper', 'digits', 'symbols']) {
    if (opts[name]) sets.push(strip(typeof opts[name] === 'string' ? opts[name] : CHARSETS[name]));
  }
  if (!sets.length) sets.push(strip(CHARSETS.lower));
  return sets;
}

/**
 * Generate a password. Options are merged over DEFAULT_OPTIONS.
 * Random mode guarantees at least one character of every enabled class.
 */
export function generate(options = {}) {
  const opts = { ...DEFAULT_OPTIONS, ...options };
  if (opts.mode === 'passphrase') return generatePassphrase(opts);
  if (opts.mode === 'pin') {
    const len = clamp(opts.length, 4, 64);
    return Array.from({ length: len }, () => pick(CHARSETS.digits)).join('');
  }
  const sets = charsetsFor(opts);
  const length = clamp(opts.length, Math.max(4, sets.length), 256);
  const all = sets.join('');
  const chars = sets.map((s) => pick(s));
  while (chars.length < length) chars.push(pick(all));
  return shuffle(chars).join('');
}

export function generatePassphrase(options = {}) {
  const opts = { ...DEFAULT_OPTIONS, ...options };
  const count = clamp(opts.words, 3, 20);
  const words = Array.from({ length: count }, () => {
    const w = WORDS[randomInt(WORDS.length)];
    return opts.capitalize ? w[0].toUpperCase() + w.slice(1) : w;
  });
  if (opts.appendNumber) {
    const i = randomInt(words.length);
    words[i] += String(randomInt(10));
  }
  return words.join(opts.separator ?? '-');
}

/** Bits of entropy a generator configuration produces (what we can actually promise). */
export function entropyOf(options = {}) {
  const opts = { ...DEFAULT_OPTIONS, ...options };
  if (opts.mode === 'passphrase') {
    const count = clamp(opts.words, 3, 20);
    return count * Math.log2(WORDS.length) + (opts.appendNumber ? Math.log2(10 * count) : 0);
  }
  if (opts.mode === 'pin') return clamp(opts.length, 4, 64) * Math.log2(10);
  const pool = charsetsFor(opts).join('').length;
  return clamp(opts.length, 4, 256) * Math.log2(pool);
}

const COMMON = new Set(
  (
    'password passw0rd 123456 12345678 123456789 1234567890 qwerty qwertz abc123 111111 letmein ' +
    'welcome admin iloveyou monkey dragon football baseball sunshine princess master login ' +
    'starwars whatever trustno1 hello freedom shadow superman batman passwort hallo secret'
  ).split(' '),
);

/**
 * Rough strength estimate for an arbitrary (possibly human-made) password.
 * Returns { bits, score 0-4, label, warnings[] }. Intentionally conservative.
 */
export function estimateStrength(password = '') {
  const warnings = [];
  if (!password) return { bits: 0, score: 0, label: 'Empty', warnings: ['Password is empty'] };
  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/[0-9]/.test(password)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(password)) pool += 33;
  // Count distinct characters so that "aaaaaaaaaaaa" does not look strong.
  const unique = new Set(password).size;
  const effLen = Math.min(password.length, unique * 2 + Math.log2(password.length + 1));
  let bits = effLen * Math.log2(Math.max(pool, 2));

  const lower = password.toLowerCase();
  const stripped = lower.replace(/[^a-z]/g, '');
  if (COMMON.has(lower) || COMMON.has(stripped)) {
    bits = Math.min(bits, 10);
    warnings.push('This is one of the most common passwords');
  }
  if (/(.)\1{2,}/.test(password)) {
    bits -= 6;
    warnings.push('Avoid repeated characters');
  }
  if (/(?:0123|1234|2345|3456|4567|5678|6789|abcd|bcde|qwer|asdf|yxcv|zxcv)/i.test(password)) {
    bits -= 8;
    warnings.push('Avoid sequences like 1234 or qwer');
  }
  if (/^[a-z]+\d{1,4}[!?.]?$/i.test(password)) {
    bits -= 10;
    warnings.push('Word followed by numbers is a very common pattern');
  }
  if (/(19|20)\d{2}/.test(password)) {
    bits -= 4;
    warnings.push('Years are easy to guess');
  }
  if (password.length < 12) warnings.push('Use at least 12 characters');
  bits = Math.max(0, Math.round(bits));
  const score = bits < 28 ? 0 : bits < 40 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const label = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'][score];
  return { bits, score, label, warnings };
}

function clamp(n, lo, hi) {
  n = Number.isFinite(+n) ? Math.round(+n) : lo;
  return Math.min(hi, Math.max(lo, n));
}
