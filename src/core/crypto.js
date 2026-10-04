// Vault encryption (Node only).
//
//   master password --scrypt(N=2^17,r=8,p=1)--> KEK
//   random 256-bit vault key (DEK) wrapped with AES-256-GCM under the KEK
//   vault JSON encrypted with AES-256-GCM under the DEK (fresh IV per save)
//
// Wrapping the DEK means a master-password change only re-wraps 32 bytes, and synced
// devices that share the DEK can keep decrypting each other's copies.

import crypto from 'node:crypto';

export const FORMAT = 'nspm-vault';
export const FORMAT_VERSION = 1;
export const DEFAULT_KDF = Object.freeze({ alg: 'scrypt', N: 2 ** 17, r: 8, p: 1 });

const b64 = (buf) => Buffer.from(buf).toString('base64');
const unb64 = (s) => Buffer.from(String(s), 'base64');

function normalizePassword(pw) {
  if (typeof pw !== 'string' || !pw) throw new Error('Master password required');
  return Buffer.from(pw.normalize('NFKC'), 'utf8');
}

export function deriveKey(password, kdf) {
  if (kdf.alg !== 'scrypt') throw new Error(`Unsupported KDF: ${kdf.alg}`);
  const { N, r, p } = kdf;
  if (!(N >= 2 ** 10 && N <= 2 ** 22) || !(r >= 1 && r <= 32) || !(p >= 1 && p <= 16)) throw new Error('KDF parameters out of range');
  const salt = unb64(kdf.salt);
  return new Promise((resolve, reject) => {
    crypto.scrypt(normalizePassword(password), salt, 32, { N, r, p, maxmem: 256 * N * r + 32 * 1024 * 1024 }, (err, key) =>
      err ? reject(err) : resolve(key),
    );
  });
}

export function seal(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  if (aad) c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { iv: b64(iv), ct: b64(ct), tag: b64(c.getAuthTag()) };
}

export function open(key, box, aad) {
  const d = crypto.createDecipheriv('aes-256-gcm', key, unb64(box.iv));
  if (aad) d.setAAD(Buffer.from(aad));
  d.setAuthTag(unb64(box.tag));
  return Buffer.concat([d.update(unb64(box.ct)), d.final()]);
}

export class WrongPasswordError extends Error {
  constructor() {
    super('Wrong master password');
    this.code = 'WRONG_PASSWORD';
  }
}

/** Create the header (kdf + wrapped key) for a brand new vault. */
export async function createKeyHeader(password, kdfOverrides = {}) {
  const vaultId = crypto.randomUUID();
  const dek = crypto.randomBytes(32);
  const header = await wrapKey(vaultId, dek, password, kdfOverrides);
  return { header, dek };
}

export async function wrapKey(vaultId, dek, password, kdfOverrides = {}) {
  const kdf = { ...DEFAULT_KDF, ...kdfOverrides, salt: b64(crypto.randomBytes(16)) };
  const kek = await deriveKey(password, kdf);
  return { format: FORMAT, v: FORMAT_VERSION, vaultId, kdf, key: seal(kek, dek, `${vaultId}:key`), keyUpdatedAt: Date.now() };
}

export async function unwrapKey(header, password) {
  checkHeader(header);
  const kek = await deriveKey(password, header.kdf);
  try {
    return open(kek, header.key, `${header.vaultId}:key`);
  } catch {
    throw new WrongPasswordError();
  }
}

function checkHeader(h) {
  if (!h || h.format !== FORMAT) throw new Error('Not an NSPM vault file');
  if (h.v > FORMAT_VERSION) throw new Error('Vault was written by a newer NSPM version');
}

/** Serialise a full vault file object (header + encrypted payload). */
export function encryptVault(header, dek, data) {
  const plaintext = Buffer.from(JSON.stringify(data), 'utf8');
  return { ...header, rev: (header.rev || 0) + 1, data: seal(dek, plaintext, header.vaultId) };
}

export function decryptVault(file, dek) {
  checkHeader(file);
  let buf;
  try {
    buf = open(dek, file.data, file.vaultId);
  } catch {
    throw new Error('Vault data failed authentication (corrupted or wrong key)');
  }
  return JSON.parse(buf.toString('utf8'));
}

export function headerOf(file) {
  const { data, ...header } = file;
  return header;
}

/** Constant-time string compare for tokens. */
export function safeEqual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function sha256(s) {
  return crypto.createHash('sha256').update(s).digest('hex');
}
