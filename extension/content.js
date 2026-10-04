// NSPM content script: finds login / sign-up / change-password forms, offers to fill,
// generate and save — asking each time unless you told it to remember your choice for
// this site. All UI lives in a closed shadow root so pages can't restyle or read it.

(() => {
  if (window.__nspmLoaded) return;
  window.__nspmLoaded = true;

  // --- messaging ------------------------------------------------------------------------

  function send(msg) {
    return new Promise((resolve, reject) => {
      try {
        chrome.runtime.sendMessage(msg, (res) => {
          if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
          if (!res) return reject(new Error('No response'));
          if (res.error) return reject(Object.assign(new Error(res.error), { code: res.code }));
          resolve(res.result);
        });
      } catch (e) {
        reject(e); // extension was reloaded; this page's script is orphaned
      }
    });
  }

  // --- field detection --------------------------------------------------------------------

  const TEXTISH = new Set(['text', 'email', 'tel', 'url', '']);
  const NOT_USERNAME = /search|captcha|otp|one.?time|verification|code|coupon|promo|zip|postal|city|phone.?code|amount|quantity/i;
  const NOT_USERNAME_AC = /^(?:cc-|address|street-address|postal-code|tel|name|given-name|family-name|organization)/; // autocomplete tokens that are never a username
  const NEW_HINT = /new|confirm|repeat|retype|again|verify|register|signup|sign.?up|create|choose/i;
  const CURRENT_HINT = /current|old|existing/i;
  const knownPasswords = new WeakSet(); // fields that were type=password at some point ("show password" toggles)

  function attrs(el) {
    return [el.name, el.id, el.getAttribute('placeholder'), el.getAttribute('aria-label'), el.getAttribute('autocomplete'), el.className].filter(Boolean).join(' ');
  }

  function isVisible(el) {
    if (!el.isConnected || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== 'hidden' && cs.display !== 'none' && cs.opacity !== '0';
  }

  function isPasswordField(el) {
    if (el.tagName !== 'INPUT') return false;
    if (el.type === 'password') {
      knownPasswords.add(el);
      return true;
    }
    return knownPasswords.has(el) && el.type === 'text';
  }

  function isUsernameField(el) {
    if (el.tagName !== 'INPUT' || !TEXTISH.has(el.type) || isPasswordField(el)) return false;
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (/username|email/.test(ac)) return true;
    if (ac === 'one-time-code' || NOT_USERNAME_AC.test(ac.replace(/^(?:section-\S+\s+)?(?:shipping|billing)\s+/, ''))) return false;
    if (el.maxLength > 0 && el.maxLength <= 3) return false; // country codes, CVC-like fields
    if (NOT_USERNAME.test(attrs(el))) return false;
    return true;
  }

  function isNewPassword(el, group) {
    const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
    if (ac.includes('new-password')) return true;
    if (ac.includes('current-password')) return false;
    const a = attrs(el);
    if (CURRENT_HINT.test(a)) return false;
    if (NEW_HINT.test(a)) return true;
    if (group.length === 3) return group.indexOf(el) > 0;
    return group.length === 2;
  }

  function groupRoot(el) {
    if (el.form) return el.form;
    // Formless SPAs: the closest ancestor that also contains a button.
    let n = el.parentElement;
    for (let i = 0; n && i < 8; i++, n = n.parentElement) {
      if (n.querySelector('button, input[type=submit], [role=button]')) return n;
    }
    return document.body;
  }

  function usernameFor(pw, root) {
    const inputs = [...root.querySelectorAll('input')].filter((i) => isVisible(i) && isUsernameField(i));
    if (!inputs.length) return null;
    const preferred = inputs.find((i) => /username|email/i.test(i.getAttribute('autocomplete') || ''));
    if (preferred) return preferred;
    const before = inputs.filter((i) => i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
    return before[before.length - 1] || inputs[0];
  }

  /** Describe the forms on the page: login forms, sign-up/change forms, username-only steps. */
  function scan() {
    const pws = [...document.querySelectorAll('input')].filter((i) => isPasswordField(i) && isVisible(i));
    const groups = new Map();
    for (const pw of pws) {
      const root = groupRoot(pw);
      if (!groups.has(root)) groups.set(root, []);
      groups.get(root).push(pw);
    }
    const logins = [];
    const creates = [];
    for (const [root, list] of groups) {
      const fresh = list.filter((p) => isNewPassword(p, list));
      const username = usernameFor(list[0], root);
      if (!fresh.length) logins.push({ root, username, password: list[0] });
      else creates.push({ root, username, current: list.find((p) => !fresh.includes(p)) || null, fresh });
    }
    let usernameOnly = null;
    if (!pws.length) {
      const cand = [...document.querySelectorAll('input')].filter((i) => isVisible(i) && isUsernameField(i));
      const strong = cand.find((i) => /username|email/i.test(i.getAttribute('autocomplete') || '') || i.type === 'email');
      const onlyField = cand.length === 1 && cand[0].form && /log.?in|sign.?in|account|user|email/i.test(attrs(cand[0]) + ' ' + (cand[0].form.getAttribute('action') || ''));
      if (strong && cand.length <= 2) usernameOnly = strong;
      else if (onlyField) usernameOnly = cand[0];
    }
    return { logins, creates, usernameOnly };
  }

  // --- filling ----------------------------------------------------------------------------

  const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
  let filling = false; // our own focus() calls must not trigger prompts
  function setValue(el, value) {
    if (!el) return;
    filling = true;
    try {
      el.focus({ preventScroll: true });
    } finally {
      filling = false;
    }
    valueSetter.call(el, value); // bypass React/Vue value trackers
    for (const type of ['input', 'change']) el.dispatchEvent(new Event(type, { bubbles: true }));
    el.dispatchEvent(new KeyboardEvent('keyup', { bubbles: true, key: 'Unidentified' }));
    lastValues.set(el, value);
  }

  function fillCreds({ username, password, totp }) {
    const code = typeof totp === 'string' ? totp : totp?.code;
    const done = () => (code && offerTotp(code), true);
    const { logins, creates, usernameOnly } = scan();
    const target = logins.find((l) => l.root.contains(document.activeElement)) || logins[0];
    if (target) {
      if (username && target.username && (!target.username.value || target.username.value !== username)) setValue(target.username, username);
      setValue(target.password, password);
      return done();
    }
    if (usernameOnly && username) {
      setValue(usernameOnly, username);
      return done();
    }
    // A change-password form: fill the current password field.
    const change = creates.find((c) => c.current);
    if (change) {
      setValue(change.current, password);
      return done();
    }
    return false;
  }

  // --- two-factor codes ---------------------------------------------------------------------

  const OTP_HINT = /otp|one.?time|2fa|totp|verification.?code|mfa|authenticat/i;
  function findOtpField() {
    return [...document.querySelectorAll('input')].find((i) => {
      if (!isVisible(i) || isPasswordField(i) || !(TEXTISH.has(i.type) || i.type === 'number')) return false;
      const ac = (i.getAttribute('autocomplete') || '').toLowerCase();
      return ac === 'one-time-code' || OTP_HINT.test(attrs(i));
    });
  }

  /** The login has a 2FA code: fill it if the page already asks for one, and show it so the user can type it. */
  function offerTotp(code) {
    const pretty = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
    const field = findOtpField();
    if (field) setValue(field, code);
    // Needs a user gesture in most browsers; when it works, pasting is one less thing to type,
    // and the background worker clears the clipboard again like after a popup copy.
    navigator.clipboard?.writeText(code).then(() => send({ type: 'clip-copied' })).catch(() => {});
    toast(field ? `2FA code ${pretty} filled` : `2FA code: ${pretty}`);
  }

  function fillGenerated(password, { focusedOnly = false } = {}) {
    const active = document.activeElement;
    if (focusedOnly && active?.tagName === 'INPUT') {
      setValue(active, password);
    } else {
      const { creates } = scan();
      const form = creates.find((c) => c.root.contains(active)) || creates[0];
      if (form) for (const f of form.fresh) setValue(f, password);
      else if (active?.tagName === 'INPUT') setValue(active, password);
      else return false;
    }
    generatedPassword = password;
    send({ type: 'generated', password }).catch(() => {});
    return true;
  }

  // --- UI (closed shadow DOM) ---------------------------------------------------------------

  const CSS = `
    :host { all: initial; }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; }
    .badge { position: fixed; z-index: 2147483646; width: 22px; height: 22px; border-radius: 6px; border: 0; padding: 0; cursor: pointer;
      display: grid; place-items: center; background: linear-gradient(135deg,#3b5bfd,#8a5cff); box-shadow: 0 1px 3px rgba(0,0,0,.25); opacity: .9; }
    .badge:hover { opacity: 1; }
    .badge.locked { background: #8a909c; }
    .badge svg, .head svg { width: 13px; height: 13px; }
    .card { position: fixed; z-index: 2147483647; width: 320px; max-width: calc(100vw - 16px); background: #fff; color: #15181d; border: 1px solid #e3e6eb;
      border-radius: 12px; box-shadow: 0 12px 32px rgba(16,24,40,.18); font-size: 13.5px; overflow: hidden; animation: pop .14s ease-out; }
    @keyframes pop { from { transform: translateY(-4px); opacity: 0; } }
    .head { display: flex; align-items: center; gap: 8px; padding: 10px 12px; border-bottom: 1px solid #eef0f3; font-weight: 600; }
    .head .logo { width: 20px; height: 20px; border-radius: 6px; display: grid; place-items: center; background: linear-gradient(135deg,#3b5bfd,#8a5cff); color: #fff; }
    .head .site { color: #687080; font-weight: 400; margin-left: auto; font-size: 12px; max-width: 140px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .item { display: flex; align-items: center; gap: 10px; width: 100%; padding: 9px 12px; border: 0; background: none; text-align: left; cursor: pointer; color: inherit; font-size: 13.5px; }
    .item:hover, .item:focus { background: #f1f3f6; outline: none; }
    .av { width: 28px; height: 28px; border-radius: 8px; flex: none; display: grid; place-items: center; color: #fff; font-weight: 700; background: #3b5bfd; }
    .t { font-weight: 600; } .s { color: #687080; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .body { padding: 10px 12px; }
    .pw { font-family: ui-monospace, Menlo, Consolas, monospace; font-size: 13.5px; background: #f1f3f6; border-radius: 8px; padding: 8px 10px; word-break: break-all; display: flex; gap: 8px; align-items: center; }
    .pw span { flex: 1; }
    .row { display: flex; gap: 8px; align-items: center; padding: 10px 12px; border-top: 1px solid #eef0f3; flex-wrap: wrap; }
    .btn { height: 30px; padding: 0 12px; border-radius: 8px; border: 1px solid #e3e6eb; background: #fff; color: #15181d; cursor: pointer; font-size: 13px; font-weight: 500; }
    .btn:hover { background: #f1f3f6; }
    .btn.primary { background: #3b5bfd; border-color: #3b5bfd; color: #fff; font-weight: 600; }
    .btn.primary:hover { filter: brightness(1.08); }
    .icon { width: 26px; height: 26px; border: 0; border-radius: 6px; background: none; cursor: pointer; color: #687080; display: grid; place-items: center; padding: 0; }
    .icon:hover { background: #e3e6eb; color: #15181d; }
    .icon svg { width: 15px; height: 15px; }
    .row { justify-content: flex-end; }
    label.rem { display: flex; gap: 6px; align-items: center; font-size: 12.5px; color: #48505e; cursor: pointer; flex-basis: 100%; user-select: none; }
    label.rem input { margin: 0; accent-color: #3b5bfd; }
    .banner { top: 14px; right: 14px; }
    .toast { position: fixed; z-index: 2147483647; bottom: 18px; right: 18px; background: #15181d; color: #fff; padding: 10px 14px; border-radius: 10px; font-size: 13px; box-shadow: 0 8px 24px rgba(0,0,0,.25); animation: pop .14s ease-out; }
    .toast.err { background: #d93a3a; }
    .muted { color: #687080; font-size: 12.5px; }
    @media (prefers-color-scheme: dark) {
      .card { background: #161920; color: #e8eaef; border-color: #272c37; }
      .head, .row { border-color: #272c37; }
      .item:hover, .item:focus, .pw { background: #1d212a; }
      .btn { background: #1d212a; color: #e8eaef; border-color: #272c37; }
      .btn:hover { background: #272c37; }
      label.rem { color: #aab0bc; }
      .icon:hover { background: #272c37; color: #fff; }
      .toast { background: #e8eaef; color: #15181d; }
    }`;
  const SVG = {
    key: 'M15 7a4 4 0 1 1-3.9 4.9L4 19v2h3v-2h2v-2h2l1.1-1.1A4 4 0 0 1 15 7z',
    lock: 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5z',
    refresh: 'M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7',
    x: 'M6 6l12 12M18 6L6 18',
  };

  let shadow = null;
  let hostEl = null;
  let openShadow = false;
  const settingsRead = chrome.storage.local.get('nspmTestOpenShadow').then((r) => (openShadow = !!r.nspmTestOpenShadow)).catch(() => {});
  function ui() {
    if (shadow && hostEl.isConnected) return shadow;
    hostEl = document.createElement('nspm-ui');
    // Closed so page scripts can't read prompts. Automated tests flip this via extension storage.
    shadow = hostEl.attachShadow({ mode: openShadow ? 'open' : 'closed' });
    // Constructable stylesheets are not subject to the page's Content-Security-Policy.
    const sheet = new CSSStyleSheet();
    sheet.replaceSync(CSS);
    shadow.adoptedStyleSheets = [sheet];
    document.documentElement.append(hostEl);
    return shadow;
  }

  function el(tag, props = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v == null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'style') for (const [p, val] of Object.entries(v)) n.style.setProperty(p, val);
      else if (k.startsWith('on')) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? '' : v);
    }
    for (const k of kids.flat()) if (k != null && k !== false) n.append(k instanceof Node ? k : document.createTextNode(String(k)));
    return n;
  }

  function svg(name, color = '#fff') {
    const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('fill', 'none');
    s.setAttribute('stroke', color === 'current' ? 'currentColor' : color);
    s.setAttribute('stroke-width', '2.4');
    s.setAttribute('stroke-linecap', 'round');
    s.setAttribute('stroke-linejoin', 'round');
    const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    p.setAttribute('d', SVG[name]);
    s.append(p);
    return s;
  }

  function hueColor(s) {
    let x = 0;
    for (const ch of String(s || '?')) x = (x * 31 + ch.charCodeAt(0)) % 360;
    return `hsl(${x} 62% 52%)`;
  }

  // Field badges ---------------------------------------------------------------------------
  const badges = new Map(); // input -> badge element
  function placeBadge(input, b) {
    const r = input.getBoundingClientRect();
    const size = Math.min(22, Math.max(16, r.height - 10));
    b.style.width = b.style.height = `${size}px`;
    b.style.top = `${r.top + (r.height - size) / 2}px`;
    // Leave room for the page's own "show password" eye icons on the right edge.
    b.style.left = `${r.right - size - (input.type === 'password' && r.width > 160 ? 34 : 6)}px`;
    b.style.display = r.width < 80 || r.bottom < 0 || r.top > innerHeight ? 'none' : 'grid';
  }

  function addBadge(input, kind) {
    if (badges.has(input)) return;
    const b = el('button', { class: 'badge' + (state?.locked ? ' locked' : ''), title: 'NSPM', tabindex: '-1', onmousedown: (e) => e.preventDefault(), onclick: (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (openCard?.anchor === input) return closeCard();
      kind === 'new' ? showGenerate(input, true) : showFill(input, true);
    } }, svg('key'));
    ui().append(b);
    badges.set(input, b);
    placeBadge(input, b);
  }

  function repositionAll() {
    for (const [input, b] of badges) {
      if (!input.isConnected || !isVisible(input)) {
        b.remove();
        badges.delete(input);
      } else placeBadge(input, b);
    }
    if (openCard && openCard.anchor) positionCard(openCard.node, openCard.anchor);
  }
  let rafPending = false;
  const schedule = () => {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(() => {
      rafPending = false;
      repositionAll();
    });
  };
  addEventListener('scroll', schedule, true);
  addEventListener('resize', schedule);

  // Cards -------------------------------------------------------------------------------------
  let openCard = null;
  function closeCard() {
    openCard?.node.remove();
    openCard = null;
  }

  function positionCard(node, anchor) {
    const r = anchor.getBoundingClientRect();
    const w = Math.min(320, innerWidth - 16);
    node.style.left = `${Math.max(8, Math.min(r.left, innerWidth - w - 8))}px`;
    const below = r.bottom + 6;
    const h = node.offsetHeight || 200;
    node.style.top = `${below + h > innerHeight && r.top - h - 6 > 0 ? r.top - h - 6 : below}px`;
  }

  const BANNER_TTL = 90 * 1000; // unanswered banners go away on their own
  function showCard(node, anchor) {
    closeCard();
    node.classList.add('card');
    if (!anchor) node.classList.add('banner');
    ui().append(node);
    openCard = { node, anchor };
    if (anchor) positionCard(node, anchor);
    else setTimeout(() => openCard?.node === node && closeCard(), BANNER_TTL);
  }

  document.addEventListener('mousedown', (e) => {
    if (openCard && !e.composedPath().includes(hostEl) && e.target !== openCard.anchor) {
      if (openCard.anchor) closeCard(); // banners stay until answered
    }
  }, true);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && openCard?.anchor) closeCard();
  }, true);

  function head(text) {
    return el('div', { class: 'head' }, el('span', { class: 'logo' }, svg('key')), text, el('span', { class: 'site' }, state?.site || location.hostname));
  }

  function rememberBox(text) {
    const cb = el('input', { type: 'checkbox' });
    return { box: el('label', { class: 'rem' }, cb, text), get checked() { return cb.checked; } };
  }

  function toast(text, error = false) {
    const t = el('div', { class: 'toast' + (error ? ' err' : '') }, text);
    ui().append(t);
    setTimeout(() => t.remove(), 3500);
  }

  // --- the three prompts --------------------------------------------------------------------

  /** Offer to fill one of the saved logins. */
  let lockedShown = false; // the "locked" card nags once per page load; the badge still opens it
  function showFill(anchor, explicit = false) {
    if (!state) return;
    if (state.locked) {
      if (!explicit && lockedShown) return;
      lockedShown = true;
      return showCard(el('div', {}, head('NSPM is locked'), el('div', { class: 'row' }, el('span', { class: 'muted' }, 'Unlock to fill your login.'), el('button', { class: 'btn primary', onclick: () => (closeCard(), send({ type: 'open-popup' })) }, 'Unlock'))), anchor);
    }
    const logins = state.logins || [];
    if (!logins.length) {
      if (!explicit) return;
      return showCard(el('div', {}, head('No saved login'), el('div', { class: 'body muted' }, 'Log in as usual — NSPM will offer to save it.')), anchor);
    }
    const remember = rememberBox(`Remember for ${state.site}`);
    const items = logins.map((l) =>
      el('button', { class: 'item', onclick: () => fillEntry(l.id, remember.checked ? 'auto' : null) },
        el('span', { class: 'av', style: { background: hueColor(l.host || l.title) } }, (l.host || l.title || '?')[0].toUpperCase()),
        el('span', {}, el('div', { class: 't' }, l.username || l.title), el('div', { class: 's' }, l.username ? l.title : 'no username'))),
    );
    const notNow = el('button', { class: 'btn', onclick: () => {
      if (remember.checked) setPolicy('autofill', 'manual', `OK — NSPM won't offer to fill on ${state.site}. Use the key icon or Ctrl+Shift+L.`);
      closeCard();
    } }, 'Not now');
    showCard(el('div', {}, head(logins.length === 1 ? 'Fill login?' : 'Choose a login'), items, el('div', { class: 'row' }, remember.box, notNow)), anchor);
  }

  async function fillEntry(id, rememberMode) {
    closeCard();
    try {
      const creds = await send({ type: 'fill', id });
      fillCreds(creds);
      if (rememberMode) setPolicy('autofill', rememberMode, `Got it — NSPM will fill automatically on ${state.site}.`);
    } catch (e) {
      toast(e.message, true);
    }
  }

  /** Offer a generated password for a sign-up / change-password form. */
  async function showGenerate(anchor, explicit = false) {
    if (!state) return;
    if (state.locked && explicit) return showFill(anchor, true);
    let gen;
    try {
      gen = await send({ type: 'generate' });
    } catch {
      return;
    }
    const remember = rememberBox(`Remember for ${state.site}`);
    const pwText = el('span', {}, gen.password);
    const regen = el('button', { class: 'icon', title: 'Another one', onclick: async () => {
      gen = await send({ type: 'generate' });
      pwText.textContent = gen.password;
    } }, svg('refresh', 'current'));
    const use = el('button', { class: 'btn primary', onclick: () => {
      closeCard();
      fillGenerated(gen.password);
      toast('Strong password filled — NSPM saves it when you submit');
      if (remember.checked) setPolicy('generate', 'auto', `NSPM will fill strong passwords automatically on ${state.site}.`);
    } }, 'Use password');
    const notNow = el('button', { class: 'btn', onclick: () => {
      if (remember.checked) setPolicy('generate', 'manual', `OK — no more suggestions on ${state.site}.`);
      closeCard();
    } }, 'Not now');
    showCard(el('div', {}, head('Use a strong password?'), el('div', { class: 'body' }, el('div', { class: 'pw' }, pwText, regen), el('div', { class: 'muted', style: { 'margin-top': '6px' } }, `${gen.entropy} bits · unique to this site`)), el('div', { class: 'row' }, remember.box, notNow, use)), anchor);
  }

  /** Save / update banner after a login or password change. */
  function showSavePrompt(p) {
    if (!p || p.quiet) return;
    const isUpdate = p.status === 'update';
    const remember = rememberBox(`Remember for ${p.site}`);
    const decide = async (decision) => {
      closeCard();
      try {
        const r = await send({ type: 'pending-decision', decision, remember: remember.checked });
        if (decision === 'save' && r.ok) toast(isUpdate ? 'Password updated in NSPM' : 'Saved to NSPM');
        else if (remember.checked) toast(`OK — NSPM won't ask to save on ${p.site}.`);
      } catch (e) {
        toast(e.message, true);
      }
    };
    showCard(el('div', {},
      head(isUpdate ? 'Update password?' : 'Save login?'),
      el('div', { class: 'body' }, isUpdate ? `Update the saved password for ${p.username || p.title}?` : `Save ${p.username ? p.username + ' on ' : 'this login for '}${p.site}?`),
      el('div', { class: 'row' }, remember.box, el('button', { class: 'btn', onclick: () => decide('dismiss') }, 'Not now'), el('button', { class: 'btn primary', onclick: () => decide('save') }, isUpdate ? 'Update' : 'Save'))), null);
  }

  async function setPolicy(action, mode, message) {
    try {
      await send({ type: 'policy', action, mode });
      if (state?.policies) state.policies[action] = { mode, remembered: true };
      if (message) toast(message);
    } catch (e) {
      toast(e.message, true);
    }
  }

  // --- capture (saving new logins and password changes) -------------------------------------

  const lastValues = new WeakMap();
  let generatedPassword = '';
  let lastCapture = '';

  document.addEventListener('input', (e) => {
    const t = e.target;
    if (t instanceof HTMLInputElement && (isPasswordField(t) || isUsernameField(t))) lastValues.set(t, t.value);
  }, true);

  function currentValue(input) {
    return input ? input.value || lastValues.get(input) || '' : '';
  }

  function collect(root) {
    const { logins, creates, usernameOnly } = scan();
    const inRoot = (x) => !root || root.contains(x.password || x.fresh?.[0]);
    const c = creates.find(inRoot);
    if (c) {
      const pw = currentValue(c.fresh[0]);
      if (pw) return { username: currentValue(c.username), password: pw };
    }
    const l = logins.find(inRoot);
    if (l) return { username: currentValue(l.username), password: currentValue(l.password) };
    if (usernameOnly && currentValue(usernameOnly)) return { usernameOnly: currentValue(usernameOnly) };
    return null;
  }

  async function capture(root) {
    if (!state || state.locked) return;
    const data = collect(root);
    if (!data) return;
    if (data.usernameOnly) {
      sessionStorage.setItem('nspm:username', data.usernameOnly);
      return;
    }
    if (!data.username) data.username = sessionStorage.getItem('nspm:username') || '';
    const key = data.username + '\u0000' + data.password;
    if (key === lastCapture) return;
    lastCapture = key;
    try {
      const res = await send({ type: 'capture', ...data });
      if (res.status === 'saved') toast(res.action === 'updated' ? 'Password updated in NSPM' : 'Saved to NSPM');
      else if (res.status === 'ask') showSavePrompt(res.prompt);
    } catch {}
  }

  document.addEventListener('submit', (e) => capture(e.target), true);
  document.addEventListener('click', (e) => {
    const b = e.target.closest?.('button, input[type=submit], input[type=button], [role=button], a');
    if (!b) return;
    const txt = (b.textContent || b.value || b.getAttribute('aria-label') || '').trim();
    const isSubmit = b.type === 'submit' || /log.?in|sign.?in|sign.?up|register|continue|next|submit|save|update|change|create|weiter|anmelden|einloggen/i.test(txt);
    // Read the fields now: single-page apps often remove the form in their own click handler.
    if (isSubmit) capture(b.form || groupRoot(b));
  }, true);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target instanceof HTMLInputElement && (isPasswordField(e.target) || isUsernameField(e.target))) capture(e.target.form || groupRoot(e.target));
  }, true);

  // --- developer: notice API keys being copied from dashboards -----------------------------

  let secretsLib = null;
  document.addEventListener('copy', async (e) => {
    if (!state || state.locked || state.policies?.save?.mode === 'manual') return;
    const a = document.activeElement;
    // Not from our own prompts, and never a password someone is copying out of a field.
    if ((hostEl && e.composedPath().includes(hostEl)) || a === hostEl || (a instanceof HTMLInputElement && (a.type === 'password' || knownPasswords.has(a)))) return;
    let text = String(getSelection() || '');
    if (!text && a instanceof HTMLInputElement) text = a.value.slice(a.selectionStart ?? 0, a.selectionEnd ?? a.value.length) || a.value;
    text = text.trim();
    if (text.length < 16 || text.length > 4000 || /\s/.test(text.replace(/\n/g, ''))) return;
    secretsLib ||= await import(chrome.runtime.getURL('lib/secrets.js')).catch(() => null);
    const det = secretsLib?.detectSecret(text);
    if (!det) return;
    if (state.policies?.save?.mode === 'auto') {
      const r = await send({ type: 'save-key', secret: text }).catch(() => null);
      if (r) toast(`Saved “${r.title}” to NSPM`);
      return;
    }
    const remember = rememberBox(`Remember for ${state.site}`);
    showCard(el('div', {}, head('Save this API key?'), el('div', { class: 'body' }, `Looks like a ${det.service} key. Keep it in NSPM so you can use it with `, el('code', {}, 'nspm run'), '.'),
      el('div', { class: 'row' }, remember.box,
        el('button', { class: 'btn', onclick: () => (closeCard(), remember.checked && setPolicy('save', 'manual', `OK — NSPM won't offer to save on ${state.site}.`)) }, 'Not now'),
        el('button', { class: 'btn primary', onclick: async () => {
          closeCard();
          const r = await send({ type: 'save-key', secret: text }).catch((e) => (toast(e.message, true), null));
          if (r) toast(`Saved “${r.title}” to NSPM`);
          if (remember.checked) setPolicy('save', 'auto');
        } }, 'Save key'))), null);
  }, true);

  // --- page lifecycle ---------------------------------------------------------------------

  let state = null;
  let autofilled = false;

  function onFocus(e) {
    const t = e.target;
    if (filling || !(t instanceof HTMLInputElement) || !state) return;
    const { logins, creates, usernameOnly } = scan();
    const create = creates.find((c) => c.fresh.includes(t));
    if (create) {
      const mode = state.policies?.generate?.mode;
      if (state.locked || t.value) return;
      if (mode === 'ask') showGenerate(t);
      else if (mode === 'auto' && !generatedPassword) {
        send({ type: 'generate' }).then((g) => {
          fillGenerated(g.password);
          toast('Strong password filled — NSPM saves it when you submit');
        });
      }
      return;
    }
    const isLoginField = logins.some((l) => l.password === t || l.username === t) || usernameOnly === t;
    if (isLoginField && state.policies?.autofill?.mode === 'ask' && (state.logins?.length || state.locked)) showFill(t);
  }
  document.addEventListener('focusin', onFocus, true);

  function decorate() {
    if (!state) return;
    const { logins, creates, usernameOnly } = scan();
    for (const l of logins) {
      addBadge(l.password, 'login');
      if (l.username) addBadge(l.username, 'login');
    }
    if (usernameOnly) addBadge(usernameOnly, 'login');
    for (const c of creates) for (const f of c.fresh) addBadge(f, 'new');
    for (const b of badges.values()) b.classList.toggle('locked', !!state.locked);

    // Remembered "automatic" fill: do it once per page, using the best match.
    if (!autofilled && !state.locked && state.policies?.autofill?.mode === 'auto' && state.logins?.length && (logins.length || usernameOnly)) {
      autofilled = true;
      fillEntry(state.logins[0].id, null);
    }
    // Field focused before we were ready (autofocus): prompt now.
    if (document.activeElement instanceof HTMLInputElement) onFocus({ target: document.activeElement });
  }

  async function refreshState() {
    try {
      state = await send({ type: 'page' });
    } catch (e) {
      state = null;
      return;
    }
    decorate();
    if (state.pending && window === top) showSavePrompt(state.pending);
  }

  // Watch for forms rendered later by single-page apps.
  let mutTimer = null;
  const hasForms = () => document.querySelector('input[type=password], input[type=email], input[autocomplete~=username]');
  new MutationObserver(() => {
    clearTimeout(mutTimer);
    mutTimer = setTimeout(() => {
      if (!hasForms()) return schedule();
      if (!state) refreshState();
      else decorate();
      schedule();
    }, 250);
  }).observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['type', 'style', 'class', 'hidden'] });

  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === 'fill-creds') sendResponse({ filled: fillCreds(msg) });
    else if (msg.type === 'insert-password') sendResponse({ ok: fillGenerated(msg.password, msg) });
    else if (msg.type === 'shortcut-fill') {
      (async () => {
        if (!state) await refreshState();
        if (!state) return;
        const { logins, usernameOnly } = scan();
        if (!logins.length && !usernameOnly) return;
        if (state.locked) return send({ type: 'open-popup' });
        if (state.logins?.length === 1) fillEntry(state.logins[0].id, null);
        else if (state.logins?.length) showFill(logins[0]?.password || usernameOnly, true);
        else toast(`No saved login for ${state.site}`);
      })();
    } else if (msg.type === 'agent') refreshState();
    else if (msg.type === 'toast') toast(msg.text, msg.error);
  });

  settingsRead.then(() => {
    if (hasForms() || window === top) refreshState();
  });
})();
