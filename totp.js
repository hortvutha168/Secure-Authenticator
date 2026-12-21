// RFC 4648 base32, RFC 6238 TOTP and otpauth:// URI parsing. No network, WebCrypto only.

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HASHES = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };

export function normalizeSecret(input) {
  return String(input || '').toUpperCase().replace(/[\s-]/g, '').replace(/=+$/, '');
}

export function base32Decode(input) {
  const clean = normalizeSecret(input);
  if (!clean) throw new Error('Secret key is empty.');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    const idx = B32.indexOf(ch);
    if (idx < 0) throw new Error('Secret key has an invalid character.');
    value = ((value << 5) | idx) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length === 0) throw new Error('Secret key is too short.');
  return new Uint8Array(out);
}

export function normalizeAlgorithm(alg) {
  const a = String(alg || 'SHA1').toUpperCase().replace('-', '');
  if (!HASHES[a]) throw new Error('Unsupported algorithm: ' + alg);
  return a;
}

export function validateParams({ algorithm, digits, period }) {
  const alg = normalizeAlgorithm(algorithm);
  const d = Number(digits ?? 6);
  const p = Number(period ?? 30);
  if (!Number.isInteger(d) || d < 6 || d > 8) throw new Error('Digits must be 6, 7 or 8.');
  if (!Number.isInteger(p) || p < 1 || p > 300) throw new Error('Period must be 1-300 seconds.');
  return { algorithm: alg, digits: d, period: p };
}

export async function totp(secretBytes, { algorithm = 'SHA1', digits = 6, period = 30, time = Date.now() } = {}) {
  const counter = Math.floor(time / 1000 / period);
  const msg = new ArrayBuffer(8);
  const view = new DataView(msg);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);
  const key = await crypto.subtle.importKey(
    'raw', secretBytes, { name: 'HMAC', hash: HASHES[normalizeAlgorithm(algorithm)] }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export function parseOtpauth(uri) {
  let u;
  try {
    u = new URL(String(uri).trim());
  } catch {
    throw new Error('Not a valid otpauth:// link.');
  }
  if (u.protocol !== 'otpauth:') throw new Error('Not an otpauth:// link.');
  if (u.hostname.toLowerCase() !== 'totp') throw new Error('Only time-based (TOTP) codes are supported.');
  const rawLabel = u.pathname.replace(/^\/+/, '');
  let label;
  try { label = decodeURIComponent(rawLabel); } catch { label = rawLabel; }
  let issuer = u.searchParams.get('issuer') || '';
  let account = label;
  const colon = label.indexOf(':');
  if (colon >= 0) {
    if (!issuer) issuer = label.slice(0, colon);
    account = label.slice(colon + 1);
  }
  const secret = normalizeSecret(u.searchParams.get('secret'));
  base32Decode(secret);
  const params = validateParams({
    algorithm: u.searchParams.get('algorithm') || 'SHA1',
    digits: u.searchParams.get('digits') || 6,
    period: u.searchParams.get('period') || 30,
  });
  return { issuer: issuer.trim(), account: account.trim(), secret, ...params };
}
