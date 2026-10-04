// NSPM extension service worker.
// Talks to the local agent through the native-messaging host and brokers every request
// from content scripts, so pages never get direct access to the vault.

import { siteKey } from './lib/domain.js';
import { detectSecret } from './lib/secrets.js';

const HOST = 'com.nspm.agent';
const PENDING_TTL = 3 * 60 * 1000;

let port = null;
let nextId = 1;
const waiting = new Map();
let state = { connected: false, locked: true, hostError: '' };

// --- native connection ---------------------------------------------------------------------

function connect() {
  if (port) return port;
  try {
    port = chrome.runtime.connectNative(HOST);
  } catch (e) {
    state = { ...state, connected: false, hostError: e.message };
    throw hostError(e.message);
  }
  port.onMessage.addListener(onNativeMessage);
  port.onDisconnect.addListener(() => {
    const msg = chrome.runtime.lastError?.message || 'Disconnected from NSPM';
    port = null;
    state = { ...state, connected: false, hostError: msg };
    for (const { reject } of waiting.values()) reject(hostError(msg));
    waiting.clear();
    updateBadge();
  });
  port.postMessage({ type: 'subscribe' });
  state = { ...state, connected: true, hostError: '' };
  updateBadge(); // a reconnect inside rpc() must also refresh the icon
  return port;
}

function hostError(msg) {
  const notInstalled = /not found|forbidden|access to the specified native messaging host/i.test(msg);
  return Object.assign(new Error(notInstalled ? 'NSPM app not connected. Run "nspm browser install" and restart the browser.' : msg), { code: notInstalled ? 'NO_HOST' : 'HOST_ERROR' });
}

function onNativeMessage(msg) {
  if (msg.event) return onAgentEvent(msg.event);
  const w = waiting.get(msg.id);
  if (!w) return;
  waiting.delete(msg.id);
  if (msg.error) w.reject(Object.assign(new Error(msg.error), { code: msg.code }));
  else w.resolve(msg.result);
}

function rpc(method, params = {}, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    let p;
    try {
      p = connect();
    } catch (e) {
      return reject(e);
    }
    const id = nextId++;
    const timer = setTimeout(() => {
      waiting.delete(id);
      reject(Object.assign(new Error('NSPM did not answer in time'), { code: 'TIMEOUT' }));
    }, timeoutMs);
    waiting.set(id, {
      resolve: (v) => (clearTimeout(timer), resolve(v)),
      reject: (e) => {
        clearTimeout(timer);
        if (e.code === 'LOCKED') setLocked(true);
        reject(e);
      },
    });
    p.postMessage({ id, method, params });
  });
}

function onAgentEvent(evt) {
  if (evt.type === 'hello') setLocked(evt.locked);
  else if (evt.type === 'lock') setLocked(true);
  else if (evt.type === 'unlock') setLocked(false);
  else if (evt.type === 'disconnected') state.connected = false;
  // Let open pages refresh their prompts (e.g. a "locked" chip turns into a fill prompt).
  if (evt.type === 'unlock' || evt.type === 'lock') broadcast({ type: 'agent', event: evt.type });
}

function setLocked(locked) {
  if (state.locked === locked) return;
  state.locked = locked;
  updateBadge();
}

function updateBadge() {
  const suffix = state.locked || !state.connected ? '-locked' : '';
  chrome.action.setIcon({ path: { 16: `icons/icon${suffix}-16.png`, 32: `icons/icon${suffix}-32.png` } }).catch(() => {});
}

async function broadcast(msg) {
  const tabs = await chrome.tabs.query({});
  for (const t of tabs) chrome.tabs.sendMessage(t.id, msg).catch(() => {});
}

// --- pending save prompts (survive the navigation that follows a login) ------------------

async function getPending(tabId) {
  const key = `pending:${tabId}`;
  const { [key]: p } = await chrome.storage.session.get(key);
  if (!p || p.expires < Date.now()) return null;
  return p;
}

async function setPending(tabId, p) {
  const key = `pending:${tabId}`;
  if (p) await chrome.storage.session.set({ [key]: { ...p, expires: Date.now() + PENDING_TTL } });
  else await chrome.storage.session.remove(key);
}

chrome.tabs.onRemoved.addListener((tabId) => setPending(tabId, null));

// --- content script requests --------------------------------------------------------------

// Our own pages (popup, also when opened in a tab/window). Content scripts report the page URL instead.
const fromExtensionPage = (sender) => sender.id === chrome.runtime.id && !!sender.url?.startsWith(chrome.runtime.getURL(''));

async function handleContent(msg, sender) {
  const url = sender.url;
  const tabId = sender.tab?.id;
  switch (msg.type) {
    case 'page': {
      const st = await rpc('site.state', { url });
      const pending = sender.frameId === 0 && tabId ? await getPending(tabId) : null;
      // Pending prompts only make sense on the same site they were captured on.
      const prompt = pending && pending.site === siteKey(url) && !st.locked ? stripSecret(pending) : null;
      return { ...st, pending: prompt };
    }
    case 'fill':
      return rpc('site.fill', { url, id: msg.id });
    case 'generate':
      return rpc('generator.generate', {});
    case 'policy':
      return rpc('policy.set', { url, action: msg.action, mode: msg.mode });
    case 'capture':
      return onCapture(msg, sender);
    case 'pending-decision':
      return onPendingDecision(msg, sender);
    case 'generated':
      // Remember generated passwords until saved, so a missed form submit never loses one.
      if (tabId) await chrome.storage.session.set({ [`generated:${tabId}`]: { url, password: msg.password, at: Date.now() } });
      return { ok: true };
    case 'open-popup':
      return openPopup();
    case 'clip-copied':
      // A content script put a 2FA code on the clipboard (after a fill): clear it like the popup does.
      return scheduleClipboardClear();
    case 'save-key':
      return saveApiKey(msg.secret, url, msg.title);
    default:
      throw new Error(`Unknown message ${msg.type}`);
  }
}

function stripSecret(p) {
  const { password, ...rest } = p;
  return rest;
}

async function onCapture({ username = '', password }, sender) {
  const url = sender.url;
  const tabId = sender.tab?.id;
  if (!password) return { status: 'ignored' };
  const verdict = await rpc('site.capture', { url, username, password });
  if (verdict.status === 'same') {
    await setPending(tabId, null);
    return { status: 'same' };
  }
  const p = { url, site: verdict.site, username, password, status: verdict.status, entryId: verdict.entryId, title: verdict.title || verdict.site };
  if (verdict.policy.mode === 'auto') {
    const res = await rpc('site.save', { url, username, password, entryId: verdict.entryId });
    await setPending(tabId, null);
    return { status: 'saved', action: res.action, site: verdict.site };
  }
  // 'manual': stay quiet, but the popup can still offer to save what was just used.
  await setPending(tabId, { ...p, quiet: verdict.policy.mode === 'manual' });
  return { status: verdict.policy.mode === 'manual' ? 'quiet' : 'ask', prompt: stripSecret(p) };
}

async function onPendingDecision({ decision, remember }, sender) {
  const tabId = sender.tab?.id ?? sender.tabId;
  const p = await getPending(tabId);
  if (!p) return { ok: false };
  await setPending(tabId, null);
  if (remember) await rpc('policy.set', { url: p.url, action: 'save', mode: decision === 'save' ? 'auto' : 'manual' });
  if (decision === 'save') {
    const res = await rpc('site.save', { url: p.url, username: p.username, password: p.password, entryId: p.entryId });
    return { ok: true, action: res.action };
  }
  return { ok: true, action: 'dismissed' };
}

async function saveApiKey(secret, url, title) {
  const det = detectSecret(secret);
  const { entry } = await rpc('entries.create', { entry: { type: 'apikey', secret, title: title || det?.service || '', service: det?.service, envName: det?.env, urls: url ? [new URL(url).origin] : [] } });
  return { ok: true, title: entry.title };
}

async function openPopup() {
  try {
    await chrome.action.openPopup();
  } catch {
    await chrome.windows.create({ url: chrome.runtime.getURL('popup.html?window=1'), type: 'popup', width: 380, height: 600 });
  }
  return { ok: true };
}

// --- popup requests (extension pages only) --------------------------------------------------

async function handlePopup(msg) {
  switch (msg.type) {
    case 'rpc':
      return rpc(msg.method, msg.params);
    case 'state':
      return { ...state, ...(await connectionCheck()) };
    case 'fill-entry':
      return fillInTab(msg.tabId, msg.id);
    case 'fill-generated':
      return chrome.tabs.sendMessage(msg.tabId, { type: 'insert-password', password: msg.password }).catch(() => ({ ok: false }));
    case 'pending':
      return getPending(msg.tabId).then((p) => (p ? stripSecret(p) : null));
    case 'pending-decision':
      return onPendingDecision({ decision: msg.decision, remember: msg.remember }, { tabId: msg.tabId });
    case 'generated':
      return chrome.storage.session.get(`generated:${msg.tabId}`).then((r) => r[`generated:${msg.tabId}`] || null);
    case 'clear-clipboard-later':
      return scheduleClipboardClear();
    default:
      throw new Error(`Unknown popup message ${msg.type}`);
  }
}

// --- clipboard clearing (popup closes immediately, so the worker does it) -----------------
// A setTimeout is the fast path while the worker is alive; the alarm guarantees the clear
// even if the worker gets suspended in between (alarms fire at >= 30 s granularity).

const CLIP_ALARM = 'nspm-clear-clipboard';
let clipTimer = null;
async function scheduleClipboardClear() {
  let seconds = 30;
  try {
    seconds = (await rpc('settings.get')).settings.clipboardClearSeconds;
  } catch {}
  clearTimeout(clipTimer);
  await chrome.alarms.clear(CLIP_ALARM).catch(() => {});
  if (seconds > 0) {
    clipTimer = setTimeout(clearClipboard, seconds * 1000);
    chrome.alarms.create(CLIP_ALARM, { delayInMinutes: Math.max(0.5, seconds / 60) });
  }
  return { seconds };
}

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name !== CLIP_ALARM) return;
  clearTimeout(clipTimer); // the fast path may already have run; clearing twice is harmless
  clearClipboard();
});

async function clearClipboard() {
  clipTimer = null;
  // The fast path ran: drop the alarm so it does not wipe whatever the user copies next
  // (it fires at >= 30 s even when the setting is shorter). From the alarm itself this is a no-op.
  chrome.alarms.clear(CLIP_ALARM).catch(() => {});
  try {
    if (!(await chrome.offscreen.hasDocument())) {
      await chrome.offscreen.createDocument({ url: 'offscreen.html', reasons: ['CLIPBOARD'], justification: 'Clear copied passwords from the clipboard' });
    }
    await chrome.runtime.sendMessage({ target: 'offscreen', type: 'clear-clipboard' });
    await chrome.offscreen.closeDocument();
  } catch {}
}

async function connectionCheck() {
  try {
    const st = await rpc('status', {}, 8000);
    setLocked(st.locked);
    return { connected: true, initialized: st.initialized, locked: st.locked, hostError: '' };
  } catch (e) {
    return { connected: false, hostError: e.message, code: e.code };
  }
}

/** Fill a login into every frame of the tab that belongs to the login's site. */
async function fillInTab(tabId, id) {
  const frames = (await chrome.webNavigation.getAllFrames({ tabId })) || [{ frameId: 0, url: (await chrome.tabs.get(tabId)).url }];
  let filled = 0;
  let totp;
  for (const f of frames) {
    if (!/^https?:/.test(f.url)) continue;
    let creds;
    try {
      creds = await rpc('site.fill', { url: f.url, id }); // the agent refuses foreign sites
    } catch {
      continue;
    }
    const r = await chrome.tabs.sendMessage(tabId, { type: 'fill-creds', ...creds, totp: creds.totp?.code }, { frameId: f.frameId }).catch(() => null);
    if (r?.filled) {
      filled++;
      totp = creds.totp?.code;
    }
  }
  // The popup copies the 2FA code to the clipboard (it has the user gesture; this worker does not).
  return { filled, totp };
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg?.target === 'offscreen') return false;
  const handler = fromExtensionPage(sender) ? handlePopup(msg) : sender.tab ? handleContent(msg, sender) : Promise.reject(new Error('Unknown sender'));
  handler.then(
    (result) => sendResponse({ result }),
    (e) => sendResponse({ error: e.message, code: e.code }),
  );
  return true;
});

// --- shortcuts & context menu ----------------------------------------------------------------

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (!tab?.id) return;
  if (command === 'fill-login') chrome.tabs.sendMessage(tab.id, { type: 'shortcut-fill' }).catch(() => {});
  if (command === 'fill-password') {
    const { password } = await rpc('generator.generate').catch(() => ({}));
    if (password) chrome.tabs.sendMessage(tab.id, { type: 'insert-password', password }).catch(() => {});
  }
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: 'nspm-generate', title: 'Generate strong password', contexts: ['editable'] });
    chrome.contextMenus.create({ id: 'nspm-fill', title: 'Fill login', contexts: ['editable'] });
    chrome.contextMenus.create({ id: 'nspm-save-key', title: 'Save as API key in NSPM', contexts: ['selection'] });
  });
});

chrome.contextMenus.onClicked.addListener(async (info, tab) => {
  if (!tab?.id) return;
  const target = { frameId: info.frameId ?? 0 };
  if (info.menuItemId === 'nspm-generate') {
    const { password } = await rpc('generator.generate').catch(() => ({}));
    if (password) chrome.tabs.sendMessage(tab.id, { type: 'insert-password', password, focusedOnly: true }, target).catch(() => {});
  } else if (info.menuItemId === 'nspm-fill') {
    chrome.tabs.sendMessage(tab.id, { type: 'shortcut-fill' }, target).catch(() => {});
  } else if (info.menuItemId === 'nspm-save-key') {
    const text = (info.selectionText || '').trim();
    try {
      const r = await saveApiKey(text, info.frameUrl || info.pageUrl);
      chrome.tabs.sendMessage(tab.id, { type: 'toast', text: `Saved “${r.title}” to NSPM` }, target).catch(() => {});
    } catch (e) {
      chrome.tabs.sendMessage(tab.id, { type: 'toast', text: e.message, error: true }, target).catch(() => {});
    }
  }
});

// Connect early so the icon reflects the lock state. If the host is missing the worker will
// simply be suspended later; every rpc() (popup, content script, alarm) reconnects on demand,
// and the pending-prompt / generated-password state lives in chrome.storage.session, not here.
try {
  connect();
} catch {
  updateBadge();
}
chrome.runtime.onStartup.addListener(() => {
  try {
    connect();
  } catch {}
});
