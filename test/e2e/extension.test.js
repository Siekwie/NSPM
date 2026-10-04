// End-to-end: real Chromium + the unpacked extension + native messaging host + agent.
// Run with: npm run test:e2e   (needs Playwright; skipped when it is not installed)

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { startSite } from './site.js';

let chromium;
try {
  ({ chromium } = await import('playwright'));
} catch {
  try {
    ({ chromium } = await import('/opt/node22/lib/node_modules/playwright/index.mjs'));
  } catch {}
}

const skip = !chromium && 'playwright is not installed';
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'nspm-e2e-home-'));
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'nspm-e2e-profile-'));
process.env.NSPM_HOME = home;

const { installNativeHost, EXTENSION_DIR, EXTENSION_ID } = await import('../../src/native/install.js');
const { connect } = await import('../../src/agent/client.js');

let ctx;
let site;
let agent;
const MASTER = 'e2e master password';

const ui = (page) => page.locator('nspm-ui');
// Set NSPM_E2E_SHOTS=/some/dir to save screenshots of every prompt.
const shot = async (page, name) => {
  if (!process.env.NSPM_E2E_SHOTS) return;
  await page.waitForTimeout(400); // let the pop-in animation finish
  await page.screenshot({ path: path.join(process.env.NSPM_E2E_SHOTS, `${name}.png`) });
};
async function rpc(method, params) {
  return agent.call(method, params);
}

before(async () => {
  if (skip) return;
  installNativeHost({ profileDirs: [profile], browsers: ['none'] });
  agent = await connect({ home });
  await rpc('vault.init', { password: MASTER });
  site = await startSite();
  ctx = await chromium.launchPersistentContext(profile, {
    headless: true,
    channel: 'chromium',
    args: [`--disable-extensions-except=${EXTENSION_DIR}`, `--load-extension=${EXTENSION_DIR}`],
  });
  let [sw] = ctx.serviceWorkers();
  sw ||= await ctx.waitForEvent('serviceworker');
  assert.ok(sw.url().startsWith(`chrome-extension://${EXTENSION_ID}/`), 'extension loaded with the stable id');
  // Extension APIs appear a moment after the worker starts.
  for (let i = 0; i < 50 && !(await sw.evaluate(() => !!globalThis.chrome?.storage)); i++) await new Promise((r) => setTimeout(r, 100));
  await sw.evaluate(() => chrome.storage.local.set({ nspmTestOpenShadow: true }));
});

after(async () => {
  await ctx?.close();
  site?.server.close();
  if (agent) await agent.call('vault.lock').catch(() => {});
  const info = JSON.parse(fs.readFileSync(path.join(home, 'agent.json'), 'utf8'));
  try {
    process.kill(info.pid, 'SIGTERM');
  } catch {}
});

test('save a new login after signing in (ask, then remember)', { skip }, async () => {
  const page = await ctx.newPage();
  await page.goto(`${site.origin}/login`);
  await page.fill('input[name=email]', 'ann@example.com');
  await page.fill('input[name=pass]', 'first-Password-1');
  await page.click('button[type=submit]');
  await page.waitForURL('**/welcome');
  // The save prompt survives the navigation and shows on the next page.
  const card = ui(page).locator('.card');
  await card.waitFor({ timeout: 10000 });
  assert.match(await card.innerText(), /Save login\?/);
  await shot(page, 'save-prompt');
  await card.locator('button.primary').click();
  await ui(page).locator('.toast').waitFor();
  const { entries } = await rpc('entries.list', {});
  assert.equal(entries.length, 1);
  assert.equal(entries[0].username, 'ann@example.com');
  await page.close();
});

test('fill prompt on focus; remembering makes it automatic', { skip }, async () => {
  const page = await ctx.newPage();
  await page.goto(`${site.origin}/login`);
  await ui(page).locator('.badge').first().waitFor({ timeout: 10000 });
  await page.focus('input[name=email]');
  const card = ui(page).locator('.card');
  await card.waitFor();
  assert.match(await card.innerText(), /Fill login\?/);
  await shot(page, 'fill-prompt');
  await card.locator('label.rem input').check();
  await card.locator('.item').first().click();
  await page.waitForFunction(() => document.querySelector('input[name=pass]').value === 'first-Password-1');
  assert.equal(await page.inputValue('input[name=email]'), 'ann@example.com');
  const { policies } = await rpc('policy.list');
  assert.equal(policies[0].autofill, 'auto');

  // Next visit: filled without asking.
  await page.goto(`${site.origin}/login`);
  await page.waitForFunction(() => document.querySelector('input[name=pass]').value === 'first-Password-1', null, { timeout: 10000 });
  await page.close();
});

test('password change is detected and offered as an update', { skip }, async () => {
  const page = await ctx.newPage();
  await page.goto(`${site.origin}/login`);
  await page.waitForFunction(() => document.querySelector('input[name=pass]').value !== '');
  await page.fill('input[name=pass]', 'second-Password-2');
  await page.click('button[type=submit]');
  await page.waitForURL('**/welcome');
  const card = ui(page).locator('.card');
  await card.waitFor({ timeout: 10000 });
  assert.match(await card.innerText(), /Update password\?/);
  await shot(page, 'update-prompt');
  await card.locator('button.primary').click();
  await ui(page).locator('.toast').waitFor();
  const { entries } = await rpc('entries.list', {});
  const { entry } = await rpc('entries.get', { id: entries[0].id });
  assert.equal(entry.password, 'second-Password-2');
  assert.equal(entry.history[0].value, 'first-Password-1');
  await page.close();
});

test('sign-up: generated password fills both fields and gets saved', { skip }, async () => {
  const page = await ctx.newPage();
  await page.goto(`${site.origin}/signup`);
  await ui(page).locator('.badge').first().waitFor({ timeout: 10000 });
  await page.fill('input[name=email]', 'bob@example.com');
  await page.focus('input[name=pw1]');
  const card = ui(page).locator('.card');
  await card.waitFor();
  assert.match(await card.innerText(), /strong password/i);
  await shot(page, 'generate-prompt');
  await card.locator('button.primary').click();
  const pw1 = await page.inputValue('input[name=pw1]');
  assert.ok(pw1.length >= 16);
  assert.equal(await page.inputValue('input[name=pw2]'), pw1);
  await page.click('button[type=submit]');
  await page.waitForURL('**/welcome');
  await ui(page).locator('.card').waitFor({ timeout: 10000 });
  await ui(page).locator('.card button.primary').click();
  await ui(page).locator('.toast').waitFor();
  const { entries } = await rpc('entries.list', { query: 'bob' });
  const { entry } = await rpc('entries.get', { id: entries[0].id });
  assert.equal(entry.password, pw1);
  assert.equal(site.submissions.at(-1).form.pw1, pw1);
  await page.close();
});

test('"not now" + remember stops save prompts for the site', { skip }, async () => {
  const page = await ctx.newPage();
  await page.goto(`${site.origin}/spa`);
  await page.waitForSelector('#p');
  await page.fill('#u', 'carol');
  await page.fill('#p', 'spa-Password-3');
  await page.click('#go');
  const card = ui(page).locator('.card');
  await card.waitFor({ timeout: 10000 });
  await card.locator('label.rem input').check();
  await card.locator('button:not(.primary)').click();
  const { policies } = await rpc('policy.list');
  assert.equal(policies.find((p) => p.site.startsWith('127.0.0.1')).save, 'manual');
  const { entries } = await rpc('entries.list', { query: 'carol' });
  assert.equal(entries.length, 0);
  await page.close();
});

test('locked vault: badge offers unlock, popup unlocks', { skip }, async () => {
  await rpc('vault.lock');
  const popup = await ctx.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await popup.fill('input[type=password]', MASTER);
  await popup.click('button[type=submit]');
  await popup.locator('input[type=search]').waitFor({ timeout: 15000 });
  assert.equal((await rpc('status')).locked, false);
  await popup.locator('.gen .pw').waitFor();
  assert.ok((await popup.locator('.gen .pw').innerText()).length >= 16);
  await popup.fill('input[type=search]', 'ann');
  await popup.locator('.item').first().waitFor();
  await popup.setViewportSize({ width: 370, height: 420 });
  await shot(popup, 'popup-search');
  await popup.close();
});

test('popup: inline "Add login" form saves with the generated password', { skip }, async () => {
  const sitePage = await ctx.newPage();
  await sitePage.goto(`${site.origin}/welcome`);
  const popup = await ctx.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html?window=1`);
  // The popup reads the active tab; make it the site page, not the popup itself.
  await sitePage.bringToFront();
  await popup.reload();
  await popup.locator('.foot .btn', { hasText: 'Add login' }).waitFor({ timeout: 15000 });
  assert.match(await popup.locator('.lockstate').innerText(), /Unlocked/);
  const generated = await popup.locator('.gen .pw').textContent();
  await popup.setViewportSize({ width: 370, height: 520 });
  await shot(popup, 'popup-site');
  await popup.locator('.foot .btn', { hasText: 'Add login' }).click();
  const form = popup.locator('form.add');
  await form.waitFor();
  await shot(popup, 'popup-add-login');
  await popup.emulateMedia({ colorScheme: 'dark' });
  await shot(popup, 'popup-add-login-dark');
  await popup.emulateMedia({ colorScheme: 'light' });
  await form.locator('input').fill('dave@example.com');
  await form.locator('button.primary').click();
  await form.waitFor({ state: 'detached' });
  const { entries } = await rpc('entries.list', { query: 'dave' });
  assert.equal(entries.length, 1);
  const { entry } = await rpc('entries.get', { id: entries[0].id });
  assert.equal(entry.password, generated);
  // The new login shows in the "This site" section right away.
  assert.match(await popup.locator('.sec', { hasText: 'This site' }).innerText(), /dave@example\.com/);
  await popup.close();
  await sitePage.close();
});

test('popup on a non-web tab explains there is nothing to fill', { skip }, async () => {
  const popup = await ctx.newPage();
  await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html?window=1`);
  await popup.locator('input[type=search]').waitFor({ timeout: 15000 });
  await popup.locator('.empty', { hasText: 'Not a web page' }).waitFor();
  assert.equal(await popup.locator('.foot .btn', { hasText: 'Add login' }).count(), 0);
  await popup.close();
});

test('copying an API key offers to save it', { skip }, async () => {
  // An earlier test remembered "manual" for saving on this site; go back to asking.
  await rpc('policy.set', { url: `${site.origin}/keys`, action: 'save', mode: null });
  const page = await ctx.newPage();
  await page.goto(`${site.origin}/keys`);
  await page.waitForTimeout(800); // the content script runs in an isolated world; give it time to fetch the site state
  await page.evaluate(() => {
    const r = document.createRange();
    r.selectNodeContents(document.getElementById('key'));
    getSelection().removeAllRanges();
    getSelection().addRange(r);
  });
  await page.keyboard.press('Control+c');
  const card = ui(page).locator('.card');
  await card.waitFor({ timeout: 10000 });
  assert.match(await card.innerText(), /Save this API key\?/);
  assert.match(await card.innerText(), /Stripe/);
  await shot(page, 'apikey-prompt');
  await card.locator('button.primary').click();
  await ui(page).locator('.toast').waitFor();
  const { entries } = await rpc('entries.list', { type: 'apikey' });
  assert.equal(entries.length, 1);
  assert.equal(entries[0].service, 'Stripe');
  await page.close();
});
