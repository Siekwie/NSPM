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

  // Settings render, including the remembered-per-site table and sync (Pro) section.
  await page.fill('.search input', '');
  await page.click('.nav-item:has-text("Settings")');
  await page.locator('h2:has-text("Sync")').waitFor();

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
