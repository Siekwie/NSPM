// Time-based one-time passwords (RFC 6238 over RFC 4226). Isomorphic: in Node the code is
// computed synchronously with node:crypto (readField and the CLI are sync), in the browser
// asynchronously with WebCrypto.

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];
export const DEFAULT_PERIOD = 30;

// Loaded once, only under Node. Browsers never evaluate this branch (and never see a static
// `node:` import), so the same file is served to the vault app.
const nodeCrypto = globalThis.process?.versions?.node ? await import('node:crypto') : null;

export function base32Encode(bytes) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/** Decode a base32 string (RFC 4648, padding and whitespace tolerated, case-insensitive). */
export function base32Decode(s) {
  const clean = normalizeSecret(s);
  if (!clean) throw new Error('Empty secret');
  const out = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error(`Invalid base32 character "${ch}"`);
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Uint8Array.from(out);
}

function normalizeSecret(s) {
  return String(s || '')
    .replace(/[\s-]/g, '')
    .replace(/=+$/, '')
    .toUpperCase();
}

/**
 * Parse what people paste: an otpauth://totp/... URI (the QR code's content) or a bare base32
 * secret, with or without spaces. Returns { secret, algorithm, digits, period }.
 */
export function parseOtpAuth(input) {
  const text = String(input || '').trim();
  if (!text) throw new Error('Enter the otpauth:// URI or the secret');
  let secret = text;
  let algorithm = 'SHA1';
  let digits = 6;
  let period = DEFAULT_PERIOD;
  if (/^otpauth:/i.test(text)) {
    let u;
    try {
      u = new URL(text);
    } catch {
      throw new Error('Not a valid otpauth:// URI');
    }
    const type = (u.host || u.pathname.split('/').filter(Boolean)[0] || '').toLowerCase();
    if (type !== 'totp') throw new Error(type === 'hotp' ? 'Counter-based (HOTP) codes are not supported, only time-based (TOTP)' : 'Not a valid otpauth://totp/ URI');
    secret = u.searchParams.get('secret') || '';
    if (u.searchParams.get('algorithm')) algorithm = u.searchParams.get('algorithm').toUpperCase().replace(/[^A-Z0-9]/g, '');
    if (u.searchParams.get('digits')) digits = Number(u.searchParams.get('digits'));
    if (u.searchParams.get('period')) period = Number(u.searchParams.get('period'));
  } else if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    throw new Error('Not a valid otpauth:// URI');
  }
  secret = normalizeSecret(secret);
  if (!secret) throw new Error('The secret is missing');
  if (!/^[A-Z2-7]+$/.test(secret)) throw new Error('The secret must be base32 (letters A-Z and digits 2-7)');
  if (!ALGORITHMS.includes(algorithm)) throw new Error(`Unsupported algorithm ${algorithm} (use SHA1, SHA256 or SHA512)`);
  if (![6, 7, 8].includes(digits)) throw new Error('Codes must have 6, 7 or 8 digits');
  if (!Number.isInteger(period) || period < 1 || period > 3600) throw new Error('The period must be between 1 and 3600 seconds');
  return { secret, algorithm, digits, period };
}

/** True when the string looks like an otpauth URI rather than a bare secret. */
export function isOtpAuthUri(s) {
  return /^otpauth:/i.test(String(s || '').trim());
}

function counterBytes(now, period) {
  const counter = Math.floor(now / 1000 / period);
  const buf = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    buf[i] = c & 255;
    c = Math.floor(c / 256);
  }
  return buf;
}

function truncate(mac, digits) {
  const offset = mac[mac.length - 1] & 15;
  const bin = ((mac[offset] & 127) << 24) | (mac[offset + 1] << 16) | (mac[offset + 2] << 8) | mac[offset + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

function window_(parsed, now) {
  const period = parsed.period || DEFAULT_PERIOD;
  return { period, expiresAt: (Math.floor(now / 1000 / period) + 1) * period * 1000 };
}

/** Current code, synchronously. Node only (uses node:crypto); browsers use generateTotpAsync. */
export function generateTotp(parsed, now = Date.now()) {
  if (!nodeCrypto) throw new Error('generateTotp is synchronous and needs Node; use generateTotpAsync in the browser');
  const p = typeof parsed === 'string' ? parseOtpAuth(parsed) : parsed;
  const { period, expiresAt } = window_(p, now);
  const mac = nodeCrypto.createHmac(p.algorithm.toLowerCase(), base32Decode(p.secret)).update(counterBytes(now, period)).digest();
  return { code: truncate(mac, p.digits), expiresAt, period };
}

/** Current code via WebCrypto (works in Node too). */
export async function generateTotpAsync(parsed, now = Date.now()) {
  const p = typeof parsed === 'string' ? parseOtpAuth(parsed) : parsed;
  const { period, expiresAt } = window_(p, now);
  const hash = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }[p.algorithm];
  const key = await globalThis.crypto.subtle.importKey('raw', base32Decode(p.secret), { name: 'HMAC', hash }, false, ['sign']);
  const mac = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, counterBytes(now, period)));
  return { code: truncate(mac, p.digits), expiresAt, period };
}

/** "123456" -> "123 456" for display. */
export function groupCode(code) {
  const s = String(code || '');
  if (s.length === 6) return `${s.slice(0, 3)} ${s.slice(3)}`;
  if (s.length === 8) return `${s.slice(0, 4)} ${s.slice(4)}`;
  return s;
}
