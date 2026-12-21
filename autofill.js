// Auto-fill helpers. Site matching is pure (unit-tested in Node); fillOtpField runs inside the
// page via chrome.scripting.executeScript, so it must be self-contained (no outer variables).

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

// "https://www.GitLab.example.com/users" -> "gitlab.example.com"; anything not a domain -> "".
export function normalizeSite(value) {
  let s = String(value || '').trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/*/, '').replace(/^https?\/\/+/, '');
  s = s.split(/[/?#:@\s]/)[0].replace(/^www\./, '').replace(/\.$/, '');
  return DOMAIN_RE.test(s) ? s : '';
}

// The website an entry may be filled on: the saved one, else the issuer if it is a domain.
export function entrySite(entry) {
  return typeof entry.site === 'string' ? entry.site : normalizeSite(entry.issuer);
}

// Exact host or a sub-domain of it. Look-alike domains never match.
export function siteMatches(site, host) {
  if (!site || !host) return false;
  const h = String(host).toLowerCase().replace(/^www\./, '').replace(/\.$/, '');
  return h === site || h.endsWith('.' + site);
}

// Runs in the page. Finds the one-time-code field (or a row of single-digit boxes) and types the code.
export function fillOtpField(code) {
  const usable = (el) => {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none' &&
      !el.disabled && !el.readOnly;
  };
  const setValue = (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    el.focus();
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll('input')]
    .filter((i) => ['text', 'tel', 'number', 'password', ''].includes(i.type) && usable(i));

  const boxes = inputs.filter((i) => i.maxLength === 1);
  if (boxes.length === code.length) {
    boxes.forEach((b, i) => setValue(b, code[i]));
    return 'filled';
  }

  const score = (i) => {
    const labels = i.labels ? [...i.labels].map((l) => l.textContent).join(' ') : '';
    const text = [i.name, i.id, i.autocomplete, i.placeholder, i.getAttribute('aria-label') || '', labels]
      .join(' ').toLowerCase();
    let n = 0;
    if (i.autocomplete === 'one-time-code') n += 10;
    if (/otp|one.?time|2fa|two.?factor|totp|mfa|verif|auth\w*.?code|passcode|digit|\bcode\b|\btoken\b/.test(text)) n += 5;
    if (i.maxLength >= 6 && i.maxLength <= 8) n += 2;
    if (i.inputMode === 'numeric' || i.type === 'tel' || i.type === 'number') n += 2;
    if (i.type === 'password' || /user|email|login|search/.test(text)) n -= 6;
    return n;
  };
  let best = null;
  let bestScore = 0;
  for (const i of inputs) {
    const s = score(i);
    if (s > bestScore) { best = i; bestScore = s; }
  }
  if (!best && inputs.length === 1) best = inputs[0];
  if (!best) return 'no-field';
  setValue(best, code);
  return 'filled';
}
