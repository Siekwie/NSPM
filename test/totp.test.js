import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseOtpAuth, generateTotp, generateTotpAsync, base32Decode, base32Encode, groupCode } from '../src/core/totp.js';

// RFC 6238 appendix B test vectors. The shared secrets are the ASCII strings
// "12345678901234567890" (SHA1), the same repeated to 32 bytes (SHA256) and to 64 bytes (SHA512).
const ascii = (s) => Uint8Array.from(Buffer.from(s, 'ascii'));
const SEED = '12345678901234567890';
const SECRETS = {
  SHA1: base32Encode(ascii(SEED)),
  SHA256: base32Encode(ascii((SEED + SEED).slice(0, 32))),
  SHA512: base32Encode(ascii((SEED + SEED + SEED + SEED).slice(0, 64))),
};
const VECTORS = [
  [59, 'SHA1', '94287082'],
  [59, 'SHA256', '46119246'],
  [59, 'SHA512', '90693936'],
  [1111111109, 'SHA1', '07081804'],
  [1111111109, 'SHA256', '68084774'],
  [1111111109, 'SHA512', '25091201'],
  [1111111111, 'SHA1', '14050471'],
  [1234567890, 'SHA1', '89005924'],
  [2000000000, 'SHA1', '69279037'],
  [20000000000, 'SHA1', '65353130'],
  [20000000000, 'SHA256', '77737706'],
  [20000000000, 'SHA512', '47863826'],
];

test('totp: RFC 6238 vectors (sync node path and async WebCrypto path)', async () => {
  for (const [seconds, algorithm, expected] of VECTORS) {
    const parsed = { secret: SECRETS[algorithm], algorithm, digits: 8, period: 30 };
    const sync = generateTotp(parsed, seconds * 1000);
    assert.equal(sync.code, expected, `${algorithm} @ ${seconds}`);
    assert.equal((await generateTotpAsync(parsed, seconds * 1000)).code, expected, `${algorithm} @ ${seconds} (async)`);
    assert.equal(sync.period, 30);
    assert.equal(sync.expiresAt, (Math.floor(seconds / 30) + 1) * 30000);
  }
  // 6 digits are the last six of the 8-digit code.
  assert.equal(generateTotp({ secret: SECRETS.SHA1, algorithm: 'SHA1', digits: 6, period: 30 }, 59000).code, '287082');
});

test('totp: base32 decode tolerates spaces, lower case and padding', () => {
  assert.deepEqual([...base32Decode('JBSWY3DPEHPK3PXP')], [...Buffer.from('Hello!\xde\xad\xbe\xef', 'latin1')]);
  assert.deepEqual(base32Decode('jbsw y3dp ehpk 3pxp'), base32Decode('JBSWY3DPEHPK3PXP===='));
  assert.equal(base32Encode(ascii('foobar')), 'MZXW6YTBOI');
  assert.deepEqual([...base32Decode('MZXW6YTBOI======')], [...ascii('foobar')]);
  assert.throws(() => base32Decode('JBSW1'), /Invalid base32/);
  assert.throws(() => base32Decode('  '), /Empty/);
});

test('totp: parseOtpAuth accepts URIs and bare secrets, rejects junk', () => {
  assert.deepEqual(parseOtpAuth('jbsw y3dp ehpk 3pxp'), { secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 });
  assert.deepEqual(parseOtpAuth('JBSWY3DPEHPK3PXP===='), { secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 });
  const uri = parseOtpAuth('otpauth://totp/GitHub:octo%40example.com?secret=jbswy3dpehpk3pxp&issuer=GitHub&algorithm=SHA-256&digits=8&period=60');
  assert.deepEqual(uri, { secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA256', digits: 8, period: 60 });
  assert.equal(parseOtpAuth('otpauth://totp/Ex?secret=JBSWY3DPEHPK3PXP').period, 30);
  assert.throws(() => parseOtpAuth('otpauth://hotp/Ex?secret=JBSWY3DPEHPK3PXP&counter=1'), /HOTP/);
  assert.throws(() => parseOtpAuth('otpauth://totp/Ex?issuer=x'), /secret is missing/);
  assert.throws(() => parseOtpAuth('otpauth://totp/Ex?secret=JBSWY3DPEHPK3PXP&algorithm=MD5'), /Unsupported algorithm/);
  assert.throws(() => parseOtpAuth('otpauth://totp/Ex?secret=JBSWY3DPEHPK3PXP&digits=4'), /6, 7 or 8/);
  assert.throws(() => parseOtpAuth('otpauth://totp/Ex?secret=JBSWY3DPEHPK3PXP&period=0'), /period/);
  assert.throws(() => parseOtpAuth('https://example.com/?secret=JBSWY3DPEHPK3PXP'), /otpauth/);
  assert.throws(() => parseOtpAuth('not base32 at all!'), /base32/);
  assert.throws(() => parseOtpAuth(''), /Enter/);
  // A string is accepted by the generators too.
  assert.match(generateTotp('JBSWY3DPEHPK3PXP').code, /^\d{6}$/);
  assert.equal(groupCode('123456'), '123 456');
  assert.equal(groupCode('12345678'), '1234 5678');
});
