// Run: node tools/test.mjs   (checks TOTP against RFC 6238 vectors and the vault crypto)
import { webcrypto } from 'node:crypto';
import assert from 'node:assert/strict';

if (!globalThis.crypto) globalThis.crypto = webcrypto;

const { totp, base32Decode, parseOtpauth } = await import('../totp.js');
const { keyFromPassword, newKdf, encryptJson, decryptJson, exportRawKey, importRawKey } = await import('../vault-crypto.js');

const ascii = (s) => new TextEncoder().encode(s);
const seeds = {
  SHA1: ascii('12345678901234567890'),
  SHA256: ascii('12345678901234567890123456789012'),
  SHA512: ascii('1234567890123456789012345678901234567890123456789012345678901234'),
};
const vectors = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];
for (const [t, s1, s256, s512] of vectors) {
  assert.equal(await totp(seeds.SHA1, { algorithm: 'SHA1', digits: 8, time: t * 1000 }), s1);
  assert.equal(await totp(seeds.SHA256, { algorithm: 'SHA256', digits: 8, time: t * 1000 }), s256);
  assert.equal(await totp(seeds.SHA512, { algorithm: 'SHA512', digits: 8, time: t * 1000 }), s512);
}
console.log('ok  RFC 6238 vectors (SHA1/256/512)');

assert.deepEqual([...base32Decode('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')], [...seeds.SHA1]);
assert.deepEqual([...base32Decode('gezd gnbv-gy3t qojq gezd gnbv gy3t qojq====')], [...seeds.SHA1]);
assert.throws(() => base32Decode('ABC1'));
assert.throws(() => base32Decode(''));
console.log('ok  base32');

const p = parseOtpauth('otpauth://totp/GitLab:me%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitLab&digits=6');
assert.deepEqual(p, { issuer: 'GitLab', account: 'me@example.com', secret: 'JBSWY3DPEHPK3PXP', algorithm: 'SHA1', digits: 6, period: 30 });
const p2 = parseOtpauth('otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&period=60&digits=8');
assert.equal(p2.issuer, 'Example');
assert.equal(p2.algorithm, 'SHA256');
assert.equal(p2.period, 60);
assert.throws(() => parseOtpauth('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP'));
assert.throws(() => parseOtpauth('https://evil.example/?secret=JBSWY3DPEHPK3PXP'));
assert.throws(() => parseOtpauth('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=12'));
console.log('ok  otpauth parsing');

const kdf = newKdf();
const key = await keyFromPassword('correct horse battery', kdf);
const blob = await encryptJson(key, { entries: [{ secret: 'JBSWY3DPEHPK3PXP' }] });
assert.equal((await decryptJson(key, blob)).entries[0].secret, 'JBSWY3DPEHPK3PXP');
const wrong = await keyFromPassword('wrong password!!', kdf);
await assert.rejects(decryptJson(wrong, blob));
const tampered = { ...blob, ct: blob.ct.slice(0, -4) + (blob.ct.endsWith('AAA=') ? 'BBB=' : 'AAA=') };
await assert.rejects(decryptJson(key, tampered));
const restored = await importRawKey(await exportRawKey(key));
assert.equal((await decryptJson(restored, blob)).entries.length, 1);
await assert.rejects(keyFromPassword('x', { ...kdf, iterations: 1000 }));
console.log('ok  vault encryption (wrong password and tampering rejected)');

// Old Authenticator .txt export shapes (made-up keys): empty account, %40 and %2F in labels,
// spaces in the account, lowercase secret, 26-char secret, 52-char secret, BOM and CRLF.
const { parseImport } = await import('../entries.js');
const oldExport = '﻿' + [
  'otpauth://totp/example.com:?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=example.com',
  'otpauth://totp/someone%40mail.test:?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=someone%40mail.test',
  'otpauth://totp/shop:support%40shop.test?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=shop',
  'otpauth://totp/Vault:029b83b5-0000-0000-0000-000000000000?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Vault',
  'otpauth://totp/site.test:ABCD%20EFGH%20IJKL?secret=MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U&issuer=site.test',
  'otpauth://totp/site.test:user%201?secret=mfrggzdfmztwq2lknnwg23tpobyxe43u&issuer=site.test',
  'otpauth://totp/site.test:?secret=MFRGGZDFMZTWQ2LKNNWG23TPOB&issuer=site.test',
  'otpauth://totp/https%2F%2Fsite.test:?secret=MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U&issuer=https%2F%2Fsite.test',
  'otpauth://totp/bad.test:?secret=11110000&issuer=bad.test',
  '',
].join('\r\n');
const imp = await parseImport(oldExport);
assert.equal(imp.found.length, 8);
assert.equal(imp.skipped.length, 1);
assert.match(imp.skipped[0], /^line 9: /);
assert.equal(imp.found[0].issuer, 'example.com');
assert.equal(imp.found[0].account, '');
assert.equal(imp.found[1].issuer, 'someone@mail.test');
assert.equal(imp.found[2].account, 'support@shop.test');
assert.equal(imp.found[4].account, 'ABCD EFGH IJKL');
assert.equal(imp.found[5].secret, 'MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U');
assert.equal(imp.found[7].issuer, 'https//site.test');
for (const e of imp.found) {
  assert.match(await totp(base32Decode(e.secret), { algorithm: e.algorithm, digits: e.digits, period: e.period }), /^\d{6}$/);
}
console.log('ok  old extension .txt export (8 imported, invalid line reported)');

const { normalizeSite, entrySite, siteMatches } = await import('../autofill.js');
assert.equal(normalizeSite('gitlab.example.com'), 'gitlab.example.com');
assert.equal(normalizeSite('https://www.GitLab.Example.com/users/sign_in'), 'gitlab.example.com');
assert.equal(normalizeSite('https//facebook.com'), 'facebook.com');
assert.equal(normalizeSite('Vault'), '');
assert.equal(normalizeSite('someone@mail.test'), '');
assert.equal(entrySite({ issuer: 'gitlab.example.com' }), 'gitlab.example.com');
assert.equal(entrySite({ issuer: 'gitlab.example.com', site: '' }), '');
assert.equal(entrySite({ issuer: 'Verpex', site: 'verpex.com' }), 'verpex.com');
assert.ok(siteMatches('gitlab.example.com', 'gitlab.example.com'));
assert.ok(siteMatches('example.com', 'login.example.com'));
assert.ok(siteMatches('facebook.com', 'www.facebook.com'));
assert.ok(!siteMatches('gitlab.example.com', 'gitlab.example.com.evil.test'));
assert.ok(!siteMatches('gitlab.example.com', 'gitlab-example.com'));
assert.ok(!siteMatches('example.com', 'notexample.com'));
assert.ok(!siteMatches('', 'example.com'));
console.log('ok  auto-fill site matching (look-alike domains rejected)');

console.log('\nall tests passed');
