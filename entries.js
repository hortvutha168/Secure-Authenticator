// Entry creation and import parsing (no chrome.* APIs, so it can be unit-tested in Node).
import { base32Decode, normalizeSecret, parseOtpauth, validateParams } from './totp.js';
import { decryptJson, keyFromPassword } from './vault-crypto.js';

export const BACKUP_FORMAT = 'secure-authenticator-backup';

export function makeEntry({ issuer = '', account = '', secret, algorithm, digits, period }) {
  const s = normalizeSecret(secret);
  base32Decode(s);
  return {
    id: crypto.randomUUID(),
    issuer: String(issuer).trim().slice(0, 100),
    account: String(account).trim().slice(0, 200),
    secret: s,
    ...validateParams({ algorithm, digits, period }),
    pinned: false,
    createdAt: Date.now(),
  };
}

// Accepts: an encrypted backup from this extension, a JSON export from the old Authenticator
// extension, or otpauth://totp/ links one per line (the old extension's .txt export).
export async function parseImport(text, backupPw) {
  const t = String(text).replace(/^\uFEFF/, '').trim();
  if (!t) throw new Error('Nothing to import.');
  let json = null;
  try { json = JSON.parse(t); } catch { /* not JSON: treat as otpauth lines */ }

  if (json && json.format === BACKUP_FORMAT) {
    if (!backupPw) throw new Error('Enter the password of this backup.');
    try {
      const key = await keyFromPassword(backupPw, json.kdf);
      const data = await decryptJson(key, json.data);
      return { found: data.entries || [], skipped: [] };
    } catch {
      throw new Error('Wrong backup password or damaged file.');
    }
  }

  const found = [];
  const skipped = [];
  if (json && typeof json === 'object') {
    const items = Array.isArray(json) ? json : Object.values(json);
    items.forEach((it, i) => {
      const name = `item ${i + 1}`;
      if (!it || typeof it !== 'object' || !it.secret) { skipped.push(`${name}: no secret`); return; }
      if (it.encrypted) {
        throw new Error('This export is encrypted by the old extension. Export it again without encryption.');
      }
      if (String(it.type ?? 'totp').toLowerCase() !== 'totp') { skipped.push(`${name}: not TOTP`); return; }
      try { found.push(makeEntry(it)); } catch (e) { skipped.push(`${name}: ${e.message}`); }
    });
  } else {
    t.split(/\r?\n/).forEach((line, i) => {
      const l = line.trim();
      if (!l) return;
      try { found.push(makeEntry(parseOtpauth(l))); } catch (e) { skipped.push(`line ${i + 1}: ${e.message}`); }
    });
  }
  if (!found.length && !skipped.length) throw new Error('No accounts found.');
  return { found, skipped };
}
