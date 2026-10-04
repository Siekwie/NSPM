// End-to-end test of the vault web app in Chromium.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Agent } from '../../src/agent/server.js';

let chromium;
try {
  ({ chromium } = await import('playwright'));
} catch {
  try {
    ({ chromium } = await import('/opt/node22/lib/node_modules/playwright/index.mjs'));
  } catch {}
}
const skip = !chromium && 'playwright is not installed';
let browser;
let agent;
after(async () => {
  await browser?.close();
  await agent?.stop();
});

test('vault app: create vault, add login and API key, search, lock/unlock', { skip }, async () => {
  agent = new Agent({ home: fs.mkdtempSync(path.join(os.tmpdir(), 'nspm-ui-e2e-')), kdf: { N: 2 ** 10 } });
  await agent.start();
  browser = await chromium.launch();
  const ctx = await browser.newContext();
  await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: agent.origin });
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  await page.goto(agent.createUiLink());

  // First run: create the vault.
  await page.fill('input[placeholder="Master password"]', 'ui master password');
  await page.fill('input[placeholder="Repeat master password"]', 'ui master password');
  await page.click('button:has-text("Create vault")');
  await page.locator('.search input').waitFor();

  // New login: password is pre-generated, Ctrl+S saves.
  await page.keyboard.press('Control+n');
  await page.fill('[data-k="urls"]', 'https://github.com/login');
  await page.fill('[data-k="username"]', 'octo@example.com');
  const generated = await page.inputValue('[data-k="password"]');
  assert.ok(generated.length >= 16, 'new logins start with a strong password');
  await page.keyboard.press('Control+s');
  await page.locator('.row:has-text("github.com")').waitFor();

  // Two-factor: paste the secret, save, and a live 6-digit code with a countdown appears.
  await page.locator('[data-k="totp"]').waitFor();
  await page.fill('[data-k="totp"]', 'jbsw y3dp ehpk 3pxp');
  await page.keyboard.press('Control+s');
  await page.locator('.toast:has-text("Saved")').waitFor();
  await page.locator('.totp-box .totp-code').waitFor();
  await page.waitForFunction(() => /^\d{3} \d{3}$/.test(document.querySelector('.totp-box .totp-code')?.textContent || ''));
  await page.locator('.row:has-text("github.com") .badge:has-text("2FA")').waitFor();
  assert.equal(await page.inputValue('[data-k="totp"]'), 'JBSWY3DPEHPK3PXP', 'bare secrets are normalised on save');
  // Ctrl+Enter in the search box copies the code.
  await page.fill('.search input', 'github');
  await page.waitForFunction(() => document.querySelectorAll('.row').length === 1);
  await page.press('.search input', 'Control+Enter');
  await page.locator('.toast:has-text("2FA code copied")').waitFor();
  assert.match(await page.evaluate(() => navigator.clipboard.readText()), /^\d{6}$/);
  await page.fill('.search input', '');
  await page.waitForFunction(() => document.querySelectorAll('.row').length === 1);

  // API key: service + env var are detected from the pasted secret.
  await page.click('button:has-text("New")');
  await page.click('.type-tabs button:has-text("API key")');
  await page.fill('[data-k="secret"]', 'sk_live_' + 'Q'.repeat(24));
  assert.equal(await page.inputValue('[data-k="envName"]'), 'STRIPE_SECRET_KEY');
  await page.click('.savebar button.primary');
  await page.locator('.row:has-text("Stripe")').waitFor();

  // Search + Enter copies the top hit's password.
  await page.fill('.search input', 'octo');
  await page.waitForFunction(() => document.querySelectorAll('.row').length === 1);
  await page.press('.search input', 'Enter');
  await page.locator('.toast:has-text("Password copied")').waitFor();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), generated);

  await page.fill('.search input', '');
  await page.waitForFunction(() => document.querySelectorAll('.row').length === 2);

  // Editing then clicking another row asks before discarding; "Keep editing" keeps the edit.
  await page.click('.row:has-text("Stripe")');
  await page.locator('[data-k="secret"]').waitFor();
  await page.click('.row:has-text("github.com")');
  await page.locator('[data-k="username"]').waitFor();
  await page.fill('[data-k="username"]', 'edited@example.com');
  await page.locator('.savebar:not(.hidden)').waitFor();
  await page.click('.row:has-text("Stripe")');
  await page.locator('.dialog:has-text("Discard unsaved changes?")').waitFor();
  await page.click('.dialog button:has-text("Keep editing")');
  await page.locator('.dialog').waitFor({ state: 'detached' });
  assert.equal(await page.inputValue('[data-k="username"]'), 'edited@example.com');
  await page.click('.row:has-text("Stripe")');
  await page.click('.dialog button:has-text("Discard")');
  await page.locator('[data-k="secret"]').waitFor();

  // Trash: the entry is read-only, no Save bar, Restore brings it back.
  await page.click('.row:has-text("github.com")');
  await page.click('.detail button:has-text("Move to trash")');
  await page.locator('.toast:has-text("to trash")').waitFor();
  await page.click('.nav-item:has-text("Trash")');
  await page.click('.row:has-text("github.com")');
  await page.locator('.detail button:has-text("Restore")').waitFor();
  assert.equal(await page.locator('.savebar').count(), 0, 'trash view has no Save bar');
  assert.ok(await page.locator('[data-k="username"]').getAttribute('readonly') !== null, 'trashed entry is read-only');
  await page.click('.detail button:has-text("Restore")');
  await page.locator('.toast:has-text("Restored")').waitFor();
  await page.click('.nav-item:has-text("All items")');
  await page.locator('.row:has-text("github.com")').waitFor();

  // Settings render, including the remembered-per-site table and sync (Pro) section.
  await page.click('.nav-item:has-text("Settings")');
  await page.locator('h2:has-text("Sync")').waitFor();

  // Change master password refuses mismatches and short passwords client-side.
  await page.fill('input[placeholder="Current master password"]', 'ui master password');
  await page.fill('input[placeholder="New master password"]', 'another long password');
  await page.fill('input[placeholder="Repeat new password"]', 'another long passwerd');
  await page.click('button:has-text("Change")');
  await page.locator('.settings .error:has-text("do not match")').waitFor();
  await page.fill('input[placeholder="New master password"]', 'short');
  await page.fill('input[placeholder="Repeat new password"]', 'short');
  await page.click('button:has-text("Change")');
  await page.locator('.settings .error:has-text("at least 8 characters")').waitFor();

  // Lock from the toolbar; unlock again.
  await page.click('button:has-text("Lock")');
  await page.fill('input[placeholder="Master password"]', 'wrong password');
  await page.click('button:has-text("Unlock")');
  await page.locator('.error:has-text("Wrong master password")').waitFor();
  await page.fill('input[placeholder="Master password"]', 'ui master password');
  await page.click('button:has-text("Unlock")');
  await page.locator('.row:has-text("github.com")').waitFor({ timeout: 15000 });
  assert.deepEqual(errors, []);
});
