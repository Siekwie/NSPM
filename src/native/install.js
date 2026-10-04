// Register the native-messaging host with Chromium-based browsers (Chrome, Chromium,
// Brave, Edge, Vivaldi) on Linux, macOS and Windows. One command, all browsers.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { BIN, ROOT, nspmHome, ensureHome } from '../agent/paths.js';

export const HOST_NAME = 'com.nspm.agent';
// Stable ID of the unpacked extension (derived from the "key" in extension/manifest.json).
export const EXTENSION_ID = 'cilekoacpikhnllmgdfodhjokkgkpffi';
export const EXTENSION_DIR = path.join(ROOT, 'extension');

const H = os.homedir();
const LINUX = {
  chrome: path.join(H, '.config/google-chrome'),
  'chrome-beta': path.join(H, '.config/google-chrome-beta'),
  chromium: path.join(H, '.config/chromium'),
  brave: path.join(H, '.config/BraveSoftware/Brave-Browser'),
  edge: path.join(H, '.config/microsoft-edge'),
  vivaldi: path.join(H, '.config/vivaldi'),
};
const MAC_BASE = path.join(H, 'Library/Application Support');
const MAC = {
  chrome: path.join(MAC_BASE, 'Google/Chrome'),
  'chrome-beta': path.join(MAC_BASE, 'Google/Chrome Beta'),
  chromium: path.join(MAC_BASE, 'Chromium'),
  brave: path.join(MAC_BASE, 'BraveSoftware/Brave-Browser'),
  edge: path.join(MAC_BASE, 'Microsoft Edge'),
  vivaldi: path.join(MAC_BASE, 'Vivaldi'),
};
const WIN_KEYS = {
  chrome: 'HKCU\\Software\\Google\\Chrome\\NativeMessagingHosts',
  chromium: 'HKCU\\Software\\Chromium\\NativeMessagingHosts',
  brave: 'HKCU\\Software\\BraveSoftware\\Brave-Browser\\NativeMessagingHosts',
  edge: 'HKCU\\Software\\Microsoft\\Edge\\NativeMessagingHosts',
};
export const BROWSERS = ['chrome', 'chrome-beta', 'chromium', 'brave', 'edge', 'vivaldi'];

export function hostManifest(launcher, extensionIds = [EXTENSION_ID]) {
  return {
    name: HOST_NAME,
    description: 'NSPM password manager',
    path: launcher,
    type: 'stdio',
    allowed_origins: [...new Set(extensionIds)].map((id) => `chrome-extension://${id}/`),
  };
}

/** Write the small launcher script the browser executes. */
export function writeLauncher(home = nspmHome()) {
  ensureHome(home);
  const envLine = process.env.NSPM_HOME ? process.env.NSPM_HOME : '';
  if (process.platform === 'win32') {
    const file = path.join(home, 'nspm-native-host.cmd');
    const env = envLine ? `set "NSPM_HOME=${envLine}"\r\n` : '';
    fs.writeFileSync(file, `@echo off\r\n${env}"${process.execPath}" "${BIN}" native-host %*\r\n`);
    return file;
  }
  const file = path.join(home, 'nspm-native-host.sh');
  const env = envLine ? `export NSPM_HOME='${envLine.replace(/'/g, `'\\''`)}'\n` : '';
  fs.writeFileSync(file, `#!/bin/sh\n${env}exec '${process.execPath}' '${BIN}' native-host "$@"\n`, { mode: 0o755 });
  fs.chmodSync(file, 0o755);
  return file;
}

/**
 * Install for the given browsers (default: every browser whose profile dir exists).
 * `profileDirs` installs into custom user-data dirs (portable / test profiles).
 */
export function installNativeHost({ browsers, extensionIds = [], profileDirs = [], home } = {}) {
  const launcher = writeLauncher(home);
  const manifest = JSON.stringify(hostManifest(launcher, [EXTENSION_ID, ...extensionIds]), null, 2);
  const results = [];
  const wanted = browsers?.length ? browsers : null;

  if (process.platform === 'win32') {
    const file = path.join(home || nspmHome(), `${HOST_NAME}.json`);
    fs.writeFileSync(file, manifest);
    for (const [name, key] of Object.entries(WIN_KEYS)) {
      if (wanted && !wanted.includes(name)) continue;
      const r = spawnSync('reg', ['add', `${key}\\${HOST_NAME}`, '/ve', '/t', 'REG_SZ', '/d', file, '/f'], { stdio: 'ignore' });
      results.push({ browser: name, location: `${key}\\${HOST_NAME}`, ok: r.status === 0 });
    }
  } else {
    const table = process.platform === 'darwin' ? MAC : LINUX;
    for (const [name, dir] of Object.entries(table)) {
      if (wanted ? !wanted.includes(name) : !fs.existsSync(dir)) continue;
      results.push(writeManifest(name, path.join(dir, 'NativeMessagingHosts'), manifest));
    }
  }
  for (const dir of profileDirs) results.push(writeManifest('custom', path.join(dir, 'NativeMessagingHosts'), manifest));
  return { launcher, results };
}

function writeManifest(browser, dir, manifest) {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, `${HOST_NAME}.json`);
    fs.writeFileSync(file, manifest);
    return { browser, location: file, ok: true };
  } catch (e) {
    return { browser, location: dir, ok: false, error: e.message };
  }
}

export function uninstallNativeHost() {
  const removed = [];
  if (process.platform === 'win32') {
    for (const key of Object.values(WIN_KEYS)) {
      const r = spawnSync('reg', ['delete', `${key}\\${HOST_NAME}`, '/f'], { stdio: 'ignore' });
      if (r.status === 0) removed.push(key);
    }
  } else {
    for (const dir of Object.values(process.platform === 'darwin' ? MAC : LINUX)) {
      const file = path.join(dir, 'NativeMessagingHosts', `${HOST_NAME}.json`);
      if (fs.existsSync(file)) {
        fs.rmSync(file);
        removed.push(file);
      }
    }
  }
  return removed;
}
