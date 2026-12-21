// Auto-lock: removes the cached vault key from in-memory session storage when the
// auto-lock time is reached. chrome.storage.session is memory-only and is also
// cleared when the browser closes.
chrome.alarms.onAlarm.addListener(async (alarm) => {
  if (alarm.name !== 'autolock') return;
  const { sk } = await chrome.storage.session.get('sk');
  if (!sk || Date.now() >= sk.exp - 1000) {
    await chrome.storage.session.remove('sk');
  }
});
