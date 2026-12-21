// Vault encryption: PBKDF2-SHA256 (600,000 rounds) -> AES-256-GCM. WebCrypto only.

export const ITERATIONS = 600000;
const MIN_ITERATIONS = 100000;
const enc = new TextEncoder();
const dec = new TextDecoder();

export function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function toB64(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromB64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function newKdf() {
  return { name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS, salt: toB64(randomBytes(16)) };
}

export async function keyFromPassword(password, kdf) {
  if (!kdf || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256' ||
      !Number.isInteger(kdf.iterations) || kdf.iterations < MIN_ITERATIONS) {
    throw new Error('Unsupported or unsafe key settings.');
  }
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: fromB64(kdf.salt), iterations: kdf.iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
}

export async function encryptJson(key, obj) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return { iv: toB64(iv), ct: toB64(ct) };
}

// Throws if the key is wrong or the data was changed (GCM authentication).
export async function decryptJson(key, data) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(data.iv) }, key, fromB64(data.ct));
  return JSON.parse(dec.decode(pt));
}

export async function exportRawKey(key) {
  return toB64(await crypto.subtle.exportKey('raw', key));
}

export function importRawKey(b64) {
  return crypto.subtle.importKey('raw', fromB64(b64), { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
}
