import { base32Decode, parseOtpauth, totp } from './totp.js';
import {
  decryptJson, encryptJson, exportRawKey, importRawKey, keyFromPassword, newKdf,
} from './vault-crypto.js';
import { BACKUP_FORMAT, makeEntry, parseImport } from './entries.js';
import { entrySite, fillOtpField, normalizeSite, siteMatches } from './autofill.js';

const $ = (id) => document.getElementById(id);
const local = chrome.storage.local;
const session = chrome.storage.session;

const MIN_PASSWORD = 10;
const FREE_ATTEMPTS = 5;
const MAX_LOCKOUT_MS = 15 * 60 * 1000;
const SCREENS = ['setup', 'unlock', 'main', 'add', 'edit', 'settings', 'import'];
const isTab = new URLSearchParams(location.search).has('tab');

const state = {
  key: null,
  vault: null,
  entries: [],
  settings: { autoLockMinutes: 5, hideCodes: false, autoFill: true },
  page: null, // { tabId, host } of the tab the popup was opened on (https only)
  editingId: null,
  dragging: false,
  revealed: new Set(),
  ticker: null,
  idleTimer: null,
};

// ---------- helpers ----------

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

// Keep this file ASCII-only: build non-ASCII characters from code points.
const DOT = String.fromCharCode(0x2022);
const SVG_NS = 'http://www.w3.org/2000/svg';
const ICON_GRIP = 'M9 6h.01M15 6h.01M9 12h.01M15 12h.01M9 18h.01M15 18h.01';
const ICON_EDIT = 'M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z';
const RING_R = 15;
const RING_C = 2 * Math.PI * RING_R;

function svgEl(tag, attrs) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  return e;
}

function icon(d, size, strokeWidth = 2) {
  const s = svgEl('svg', { viewBox: '0 0 24 24', width: size, height: size, 'aria-hidden': 'true', class: 'svg' });
  s.style.strokeWidth = String(strokeWidth);
  s.append(svgEl('path', { d }));
  return s;
}

function ring() {
  const wrap = el('div', 'ring');
  const s = svgEl('svg', { viewBox: '0 0 36 36', width: 36, height: 36, 'aria-hidden': 'true' });
  s.append(
    svgEl('circle', { class: 'track', cx: 18, cy: 18, r: RING_R }),
    svgEl('circle', { class: 'bar-progress', cx: 18, cy: 18, r: RING_R, 'stroke-dasharray': RING_C.toFixed(2) }),
  );
  wrap.append(s, el('span', 'secs'));
  return wrap;
}

let toastTimer;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, 1500);
}

async function busy(button, fn) {
  button.disabled = true;
  try { return await fn(); } finally { button.disabled = false; }
}

// Two-click confirmation for destructive buttons.
function armed(button, label, action) {
  const original = button.textContent;
  let timer;
  button.addEventListener('click', async () => {
    if (!button.classList.contains('armed')) {
      button.classList.add('armed');
      button.textContent = label;
      timer = setTimeout(() => { button.classList.remove('armed'); button.textContent = original; }, 4000);
      return;
    }
    clearTimeout(timer);
    button.classList.remove('armed');
    button.textContent = original;
    await action();
  });
}

function show(name) {
  for (const s of SCREENS) $('screen-' + s).hidden = s !== name;
  if (name === 'main') { render(); startTicker(); } else { stopTicker(); }
  const first = $('screen-' + name).querySelector('input[type=password], input[type=text], input[type=search]');
  if (first) first.focus();
}

function checkNewPassword(pw, pw2) {
  if (pw.length < MIN_PASSWORD) return `Use at least ${MIN_PASSWORD} characters.`;
  if (pw !== pw2) return 'Passwords do not match.';
  return '';
}

// ---------- vault & session ----------

async function saveVault() {
  state.vault.data = await encryptJson(state.key, { entries: state.entries });
  await local.set({ vault: state.vault });
}

// Auto-lock "Never": the vault key is kept in chrome.storage.local (on disk) so no password is asked.
// Any other choice deletes it again, so the master password protects the vault once more.
const NEVER_LOCK = -1;
const MAX_TIMER_MS = 2 ** 31 - 1;

async function rememberKey() {
  const mins = Number(state.settings.autoLockMinutes);
  await chrome.alarms.clear('autolock');
  if (state.key && mins === NEVER_LOCK) {
    await local.set({ dk: await exportRawKey(state.key) });
    await session.remove('sk');
    return;
  }
  await local.remove('dk');
  if (!state.key || !(mins > 0)) {
    await session.remove('sk');
    return;
  }
  const exp = Date.now() + mins * 60000;
  await session.set({ sk: { raw: await exportRawKey(state.key), exp } });
  await chrome.alarms.create('autolock', { when: exp });
}

async function restoreKey() {
  const { dk } = await local.get('dk');
  if (dk) return importRawKey(dk);
  const { sk } = await session.get('sk');
  if (!sk) return null;
  if (Date.now() >= sk.exp) {
    await session.remove('sk');
    return null;
  }
  return importRawKey(sk.raw);
}

async function openWithKey(key) {
  const data = await decryptJson(key, state.vault.data); // throws on wrong key
  state.key = key;
  state.entries = Array.isArray(data.entries) ? data.entries : [];
  await rememberKey();
  resetIdle();
  show('main');
  await maybeAutoFill();
}

async function lock() {
  state.key = null;
  state.entries = [];
  state.revealed.clear();
  await session.remove('sk');
  await local.remove('dk'); // "Lock now" also asks for the password once in Never mode
  await chrome.alarms.clear('autolock');
  show('unlock');
}

// In-page inactivity lock (matters when the extension is open in a tab).
function resetIdle() {
  clearTimeout(state.idleTimer);
  const mins = Number(state.settings.autoLockMinutes);
  if (!state.key || mins === NEVER_LOCK) return;
  state.idleTimer = setTimeout(lock, Math.min((mins > 0 ? mins : 5) * 60000, MAX_TIMER_MS));
}
for (const ev of ['mousedown', 'keydown']) document.addEventListener(ev, resetIdle, true);

// ---------- brute-force delay ----------

async function getAuth() {
  const { auth } = await local.get('auth');
  return auth || { fails: 0, until: 0 };
}
async function lockoutRemaining() {
  return Math.max(0, (await getAuth()).until - Date.now());
}
async function recordFail() {
  const a = await getAuth();
  a.fails += 1;
  if (a.fails >= FREE_ATTEMPTS) {
    a.until = Date.now() + Math.min(30000 * 2 ** (a.fails - FREE_ATTEMPTS), MAX_LOCKOUT_MS);
  }
  await local.set({ auth: a });
}

// ---------- entries ----------

function codeFor(e, time) {
  return totp(base32Decode(e.secret), { algorithm: e.algorithm, digits: e.digits, period: e.period, time });
}

function formatCode(code) {
  const half = Math.floor(code.length / 2);
  return code.slice(0, half) + ' ' + code.slice(half);
}

function matchesPage(e) {
  return !!state.page && siteMatches(entrySite(e), state.page.host);
}

// Accounts for the current website first, then pinned ones, then the user's order.
function sortedEntries() {
  const rank = (e) => (matchesPage(e) ? 0 : 2) + (e.pinned ? 0 : 1);
  return [...state.entries].sort((a, b) => rank(a) - rank(b));
}

// ---------- auto-fill ----------

const sleep = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

async function detectPage() {
  if (isTab || !chrome.tabs) return null;
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.url) return null;
    const u = new URL(tab.url);
    if (u.protocol !== 'https:') return null;
    return { tabId: tab.id, host: u.hostname.toLowerCase() };
  } catch {
    return null;
  }
}

// Fills only when the tab's site matches the account's website (phishing protection).
async function fillCode(e) {
  if (!matchesPage(e)) return false;
  let now = Date.now();
  const remaining = e.period - ((now / 1000) % e.period);
  if (remaining < 2) { // about to expire: wait for the next code
    await sleep(remaining * 1000 + 150);
    now = Date.now();
  }
  const code = await codeFor(e, now);
  try {
    const [res] = await chrome.scripting.executeScript({
      target: { tabId: state.page.tabId }, func: fillOtpField, args: [code],
    });
    if (res && res.result === 'filled') {
      toast('Code filled');
      setTimeout(() => window.close(), 600);
      return true;
    }
    toast('No code field found on this page');
  } catch {
    toast('Cannot fill on this page');
  }
  return false;
}

async function maybeAutoFill() {
  if (!state.settings.autoFill || !state.page) return;
  const matches = state.entries.filter(matchesPage);
  if (matches.length === 1) await fillCode(matches[0]);
}

function render() {
  const q = $('search').value.trim().toLowerCase();
  const list = $('list');
  list.replaceChildren();
  $('empty').hidden = state.entries.length > 0;
  for (const e of sortedEntries()) {
    if (q && !`${e.issuer} ${e.account}`.toLowerCase().includes(q)) continue;
    list.append(buildRow(e));
  }
  tick();
}

function buildRow(e) {
  const li = el('li', 'entry');
  li.dataset.id = e.id;
  const isMatch = matchesPage(e);
  if (isMatch) li.classList.add('match');
  // No dragging while searching or while site matches are moved to the top.
  const anyMatch = state.entries.some(matchesPage);
  if (!$('search').value.trim() && !anyMatch) {
    li.draggable = true;
    const grip = el('span', 'grip');
    grip.title = 'Drag to reorder';
    grip.append(icon(ICON_GRIP, 18, 3));
    li.append(grip);
    li.addEventListener('dragstart', (ev) => {
      state.dragging = true;
      li.classList.add('dragging');
      ev.dataTransfer.effectAllowed = 'move';
      ev.dataTransfer.setData('text/plain', '');
    });
    li.addEventListener('dragend', onDragEnd);
  }
  const info = el('div', 'info');
  const issuer = el('div', 'issuer');
  issuer.append(el('span', 'name', e.issuer || '(no issuer)'));
  if (isMatch) issuer.append(el('span', 'site-badge', 'This site'));
  if (e.pinned) issuer.append(el('span', 'pin', 'Pinned'));
  const code = el('button', 'code', '--- ---');
  code.type = 'button';
  code.title = isMatch ? 'Click to fill on this page' : 'Click to copy';
  code.addEventListener('click', async () => {
    if (isMatch && await fillCode(e)) return;
    await copyCode(e, li);
  });
  info.append(issuer, code, el('div', 'account', e.account));
  const side = el('div', 'side');
  const edit = el('button', 'icon edit');
  edit.type = 'button';
  edit.title = 'Edit';
  edit.append(icon(ICON_EDIT, 16));
  edit.addEventListener('click', () => openEdit(e.id));
  side.append(edit, ring());
  li.append(info, side);
  return li;
}

// ---------- drag to reorder ----------

const EDGE_PX = 40;

function onDragOver(ev) {
  if (!state.dragging) return;
  ev.preventDefault();
  ev.dataTransfer.dropEffect = 'move';
  const list = $('list');
  const dragged = list.querySelector('.entry.dragging');
  if (!dragged) return;
  const before = [...list.querySelectorAll('.entry:not(.dragging)')].find((row) => {
    const box = row.getBoundingClientRect();
    return ev.clientY < box.top + box.height / 2;
  });
  if (before) {
    if (dragged.nextElementSibling !== before) list.insertBefore(dragged, before);
  } else if (list.lastElementChild !== dragged) {
    list.append(dragged);
  }
  // Scroll the popup when dragging near its top or bottom edge.
  const scroller = document.querySelector('main');
  const area = scroller.getBoundingClientRect();
  if (ev.clientY < area.top + EDGE_PX) scroller.scrollBy(0, -12);
  else if (ev.clientY > area.bottom - EDGE_PX) scroller.scrollBy(0, 12);
}

async function onDragEnd(ev) {
  ev.currentTarget.classList.remove('dragging');
  state.dragging = false;
  const byId = new Map(state.entries.map((e) => [e.id, e]));
  const next = [...$('list').children].map((row) => byId.get(row.dataset.id)).filter(Boolean);
  if (next.length !== state.entries.length) { render(); return; }
  if (next.every((e, i) => e === state.entries[i])) return;
  state.entries = next;
  await saveVault();
  render();
}

$('list').addEventListener('dragover', onDragOver);
$('list').addEventListener('drop', (ev) => ev.preventDefault());

async function tick() {
  const now = Date.now();
  for (const row of $('list').children) {
    const e = state.entries.find((x) => x.id === row.dataset.id);
    if (!e) continue;
    const secs = now / 1000;
    const counter = Math.floor(secs / e.period);
    const remaining = e.period - (secs % e.period);
    const expiring = remaining <= 5;
    const ringEl = row.querySelector('.ring');
    ringEl.classList.toggle('expiring', expiring);
    ringEl.querySelector('.bar-progress')
      .setAttribute('stroke-dashoffset', (RING_C * (1 - remaining / e.period)).toFixed(2));
    ringEl.querySelector('.secs').textContent = String(Math.ceil(remaining));
    const codeEl = row.querySelector('.code');
    codeEl.classList.toggle('expiring', expiring);
    const hidden = state.settings.hideCodes && !state.revealed.has(e.id);
    codeEl.classList.toggle('masked', hidden);
    const stamp = `${counter}|${hidden}`;
    if (row.dataset.stamp !== stamp) {
      row.dataset.stamp = stamp;
      if (hidden) {
        const half = Math.floor(e.digits / 2);
        codeEl.textContent = DOT.repeat(half) + ' ' + DOT.repeat(e.digits - half);
      } else {
        codeEl.textContent = formatCode(await codeFor(e, now));
      }
    }
  }
}

function startTicker() {
  if (!state.ticker) state.ticker = setInterval(tick, 500);
}
function stopTicker() {
  clearInterval(state.ticker);
  state.ticker = null;
}

async function copyCode(e, row) {
  try {
    await navigator.clipboard.writeText(await codeFor(e, Date.now()));
    if (state.settings.hideCodes) {
      state.revealed.add(e.id);
      setTimeout(() => { state.revealed.delete(e.id); tick(); }, 10000);
      tick();
    }
    row.classList.add('copied');
    setTimeout(() => row.classList.remove('copied'), 1200);
    toast('Code copied');
  } catch {
    toast('Could not copy');
  }
}

function openEdit(id) {
  const e = state.entries.find((x) => x.id === id);
  if (!e) return;
  state.editingId = id;
  $('edit-issuer').value = e.issuer;
  $('edit-account').value = e.account;
  $('edit-site').value = entrySite(e);
  $('edit-error').textContent = '';
  $('edit-pinned').checked = !!e.pinned;
  show('edit');
}

// ---------- import ----------

function mergeEntries(found) {
  const seen = new Set(state.entries.map((e) => `${e.secret}|${e.issuer}|${e.account}`));
  let added = 0;
  for (const raw of found) {
    let e;
    try { e = makeEntry(raw); e.pinned = !!raw.pinned; } catch { continue; }
    const k = `${e.secret}|${e.issuer}|${e.account}`;
    if (seen.has(k)) continue;
    seen.add(k);
    state.entries.push(e);
    added++;
  }
  return added;
}

// ---------- event wiring ----------

$('setup-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const btn = ev.submitter;
  busy(btn, async () => {
    const msg = checkNewPassword($('setup-pw').value, $('setup-pw2').value);
    $('setup-error').textContent = msg;
    if (msg) return;
    state.vault = { v: 1, kdf: newKdf(), data: null };
    state.key = await keyFromPassword($('setup-pw').value, state.vault.kdf);
    state.entries = [];
    await saveVault();
    $('setup-pw').value = '';
    $('setup-pw2').value = '';
    await rememberKey();
    resetIdle();
    show('main');
  });
});

$('unlock-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const btn = ev.submitter;
  busy(btn, async () => {
    const err = $('unlock-error');
    err.textContent = '';
    const wait = await lockoutRemaining();
    if (wait > 0) {
      err.textContent = `Too many wrong attempts. Try again in ${Math.ceil(wait / 1000)} s.`;
      return;
    }
    const pw = $('unlock-pw').value;
    let key;
    try {
      key = await keyFromPassword(pw, state.vault.kdf);
      await decryptJson(key, state.vault.data);
    } catch {
      await recordFail();
      err.textContent = 'Wrong password.';
      $('unlock-pw').select();
      return;
    }
    $('unlock-pw').value = '';
    await local.remove('auth');
    await openWithKey(key);
  });
});

armed($('btn-reset'), 'Click again to ERASE all accounts', async () => {
  await local.clear();
  await session.clear();
  await chrome.alarms.clear('autolock');
  state.vault = null;
  show('setup');
});

$('btn-lock').addEventListener('click', lock);
$('btn-add').addEventListener('click', () => {
  $('add-form').reset();
  $('add-error').textContent = '';
  show('add');
});
$('btn-settings').addEventListener('click', () => {
  $('set-autolock').value = String(state.settings.autoLockMinutes);
  $('set-hide').checked = !!state.settings.hideCodes;
  updateAutolockHint();
  $('set-autofill').checked = state.settings.autoFill !== false;
  $('pw-form').reset();
  $('pw-error').textContent = '';
  show('settings');
});
$('search').addEventListener('input', render);
for (const b of document.querySelectorAll('button.back')) {
  b.addEventListener('click', () => show('main'));
}

$('add-uri').addEventListener('input', () => {
  const v = $('add-uri').value.trim();
  if (!v) { $('add-error').textContent = ''; return; }
  try {
    const p = parseOtpauth(v);
    $('add-issuer').value = p.issuer;
    $('add-account').value = p.account;
    $('add-secret').value = p.secret;
    $('add-algorithm').value = p.algorithm;
    $('add-digits').value = String(p.digits);
    $('add-period').value = String(p.period);
    $('add-uri').value = '';
    $('add-error').textContent = '';
  } catch (e) {
    $('add-error').textContent = e.message;
  }
});

$('add-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    const e = makeEntry({
      issuer: $('add-issuer').value,
      account: $('add-account').value,
      secret: $('add-secret').value,
      algorithm: $('add-algorithm').value,
      digits: $('add-digits').value,
      period: $('add-period').value,
    });
    await codeFor(e, Date.now());
    state.entries.push(e);
    await saveVault();
    $('add-form').reset();
    show('main');
    toast('Account added');
  } catch (e) {
    $('add-error').textContent = e.message;
  }
});

$('edit-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const e = state.entries.find((x) => x.id === state.editingId);
  if (!e) return show('main');
  const siteInput = $('edit-site').value.trim();
  const site = normalizeSite(siteInput);
  if (siteInput && !site) {
    $('edit-error').textContent = 'Enter a website like gitlab.example.com, or leave it empty.';
    return;
  }
  e.site = site;
  e.issuer = $('edit-issuer').value.trim().slice(0, 100);
  e.account = $('edit-account').value.trim().slice(0, 200);
  e.pinned = $('edit-pinned').checked;
  await saveVault();
  show('main');
});

armed($('btn-delete'), 'Click again to delete', async () => {
  state.entries = state.entries.filter((x) => x.id !== state.editingId);
  await saveVault();
  show('main');
  toast('Deleted');
});

function updateAutolockHint() {
  const mins = Number(state.settings.autoLockMinutes);
  const hint = $('autolock-hint');
  if (mins >= 1440) {
    hint.textContent = 'Also locks when Chrome is closed.';
  } else {
    hint.textContent = '';
  }
}

$('set-autolock').addEventListener('change', async () => {
  state.settings.autoLockMinutes = Number($('set-autolock').value);
  await local.set({ settings: state.settings });
  await rememberKey();
  resetIdle();
  updateAutolockHint();
});
$('set-hide').addEventListener('change', async () => {
  state.settings.hideCodes = $('set-hide').checked;
  await local.set({ settings: state.settings });
});
$('set-autofill').addEventListener('change', async () => {
  state.settings.autoFill = $('set-autofill').checked;
  await local.set({ settings: state.settings });
});

$('btn-export').addEventListener('click', async () => {
  await saveVault();
  const backup = {
    format: BACKUP_FORMAT, v: 1, exportedAt: new Date().toISOString(),
    kdf: state.vault.kdf, data: state.vault.data,
  };
  const url = URL.createObjectURL(new Blob([JSON.stringify(backup, null, 2)], { type: 'application/json' }));
  const a = el('a');
  a.href = url;
  a.download = `authenticator-backup-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
});

$('btn-import').addEventListener('click', () => {
  $('imp-file').value = '';
  $('imp-text').value = '';
  $('imp-pw').value = '';
  $('imp-error').textContent = '';
  show('import');
});

$('imp-file').addEventListener('change', async () => {
  const f = $('imp-file').files[0];
  if (!f) return;
  if (f.size > 2 * 1024 * 1024) { $('imp-error').textContent = 'File is too large.'; return; }
  $('imp-text').value = await f.text();
});

$('btn-do-import').addEventListener('click', (ev) => {
  busy(ev.currentTarget, async () => {
    $('imp-error').textContent = '';
    try {
      const { found, skipped } = await parseImport($('imp-text').value, $('imp-pw').value);
      const added = mergeEntries(found);
      await saveVault();
      $('imp-text').value = '';
      $('imp-pw').value = '';
      $('imp-file').value = '';
      const dupes = found.length - added;
      const summary = `Imported ${added}` + (dupes ? `, ${dupes} already present` : '');
      if (skipped.length) {
        // Stay on this screen so the user sees which lines were not imported and why.
        $('imp-error').textContent = `${summary}. Skipped ${skipped.length}: ${skipped.join('; ')}`;
      } else {
        show('main');
        toast(summary);
      }
    } catch (e) {
      $('imp-error').textContent = e.message;
    }
  });
});

$('pw-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const btn = ev.submitter;
  busy(btn, async () => {
    const err = $('pw-error');
    err.textContent = '';
    try {
      const k = await keyFromPassword($('pw-current').value, state.vault.kdf);
      await decryptJson(k, state.vault.data);
    } catch {
      err.textContent = 'Current password is wrong.';
      return;
    }
    const msg = checkNewPassword($('pw-new').value, $('pw-new2').value);
    if (msg) { err.textContent = msg; return; }
    const kdf = newKdf();
    const key = await keyFromPassword($('pw-new').value, kdf);
    state.vault.kdf = kdf;
    state.key = key;
    await saveVault();
    await rememberKey();
    $('pw-form').reset();
    toast('Password changed');
  });
});

$('btn-tab').addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('popup.html?tab=1') });
  window.close();
});

// ---------- start ----------

async function init() {
  if (isTab) document.body.classList.add('tab');
  const { vault, settings } = await local.get(['vault', 'settings']);
  if (settings) state.settings = { ...state.settings, ...settings };
  state.page = await detectPage();
  if (!vault) { show('setup'); return; }
  state.vault = vault;
  const key = await restoreKey().catch(() => null);
  if (key) {
    try {
      await openWithKey(key);
      return;
    } catch {
      await session.remove('sk');
      await local.remove('dk');
    }
  }
  show('unlock');
}

init();
