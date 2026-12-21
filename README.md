# Secure Authenticator (Chrome extension)

Offline TOTP authenticator: it shows the same 6-8 digit codes as Google Authenticator and similar apps.

## Install
1. Open `chrome://extensions`, turn on **Developer mode**.
2. **Load unpacked** and pick this folder.
3. Pin the extension and create a master password.

## Security
- Permissions: `storage`, `alarms`, `activeTab`, `scripting`. No host permissions, no content scripts,
  no network. The page policy (CSP) blocks remote scripts and all network connections (`connect-src 'none'`).
- Auto-fill: when you click the extension icon, `activeTab` gives it access to that one tab only, for that
  moment. A code is filled only when the tab is `https` and its host equals the account's website (or is a
  sub-domain of it), so look-alike phishing sites get nothing. Set or clear the website per account under
  Edit > Auto-fill website. The website defaults to the issuer when the issuer is a domain.
- Keys are stored encrypted in `chrome.storage.local`: AES-256-GCM, with the key derived from the
  master password by PBKDF2-SHA256 (600,000 rounds, random salt). A wrong password or a changed
  file fails the GCM check.
- When the vault is unlocked, the key is kept only in memory (`chrome.storage.session`, which Chrome
  clears when it closes) until the auto-lock time. Choose "When the popup closes" to never keep it.
- After 5 wrong passwords, each further try waits longer (up to 15 min). This only slows down
  guessing in the UI. The real protection is a long master password.
- Backups are encrypted with the master password. A plain export from the old extension holds your
  secrets in clear text, so delete it after you import it.

## Moving from the old extension
In the old extension, export your accounts without encryption (or copy the otpauth links). Then use
Settings > Import here. Check that one code matches in both extensions, delete the export file, then
remove the old extension.

QR scanning is not included. On a site's setup page, use "can't scan? enter the key" and paste the key.

## Development
- `node tools/test.mjs`: RFC 6238 test vectors, otpauth parsing, encryption round trip.
- `node tools/make-icons.mjs`: rebuilds the icons.
