// nspm command line. Fast paths for everyday work and for developers' secrets.

import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { c, die, fail, info, readStdin, promptHidden, prompt, copyToClipboard, openUrl, parseArgs, flushStdio } from './io.js';
import { connect } from '../agent/client.js';
import { runAgent, ping } from '../agent/server.js';
import { paths, readJson, ROOT } from '../agent/paths.js';
import { startAgentProcess } from '../agent/client.js';
import { generate, entropyOf, estimateStrength } from '../core/generator.js';
import { parseDotenv, findReferences, substitute, serialize, hasReference, makeReference } from '../core/envfile.js';

const VERSION = readJson(path.join(ROOT, 'package.json'), {}).version;

const HELP = `${c.bold('nspm')} — a password manager that doesn't suck

${c.bold('Everyday')}
  nspm ui                         open the vault app in your browser
  nspm gen [-l 24] [--words 5] [--pin 6] [--no-symbols] [-c]
                                  generate a password (no vault needed), -c copies it
  nspm ls [query] [--type login|key|note] [--tag t]
  nspm get <query> [field] [-c]   print (or copy) a password / secret / any field (field "totp" = current 2FA code)
  nspm totp <query> [-c]          print (or copy) the current two-factor code
  nspm add login <url> [-u user] [--generate]
  nspm add key <NAME> [--project p] [--service s]    secret is read from stdin or a prompt
  nspm edit <query> [--title t] [-u user] [--url u] [--tag t] [--notes n] [--password] [--totp uri|secret]
  nspm fav <query>                toggle favorite
  nspm history <query> [--show]   previous passwords / secrets (masked unless --show)
  nspm rm <query>
  nspm trash [--empty]            list trashed entries, or delete them for good
  nspm restore <query>            bring an entry back from the trash
  nspm import <file>              Chrome/Brave/Edge CSV, Bitwarden, 1Password, LastPass, nspm JSON
  nspm export [--csv] [-o file]

${c.bold('Developers')}
  nspm run [-p project] [-e .env.nspm] -- <cmd...>
                                  run a command with secrets injected as env vars
  nspm env [-p project] [-e file] [--format dotenv|shell|json|powershell]
  nspm import-env [.env] [-p project] [--all] [-w .env.nspm]
                                  move secrets out of a .env into the vault, leave nspm:// references
  nspm ref <query> [field]        print a reference, e.g. nspm://Stripe live/secret

${c.bold('Vault & agent')}
  nspm init | unlock | lock | status | passwd
  nspm browser install [--browser brave,chrome,...] [--extension-id id]
  nspm browser path               folder to "Load unpacked" in chrome://extensions
  nspm sync setup <url> <token> | now | status | off       (NSPM Pro)
  nspm agent [status|stop|restart]  run the agent in the foreground, or inspect/stop/restart it
  nspm sync-server [--port 8787] [--data dir]              host the sync service
  nspm sync-server add-account <email> [--months 12] [--data dir]

References in env files: KEY=nspm://<entry title|id|ENV_NAME>/<field>   (field optional)
Set NSPM_HOME to use a different vault location. Version ${VERSION}.`;

let client;
async function agent() {
  return (client ||= await connect());
}

/** Call the agent; if the vault is locked (or new), unlock/init interactively and retry. */
async function call(method, params) {
  const a = await agent();
  try {
    return await a.call(method, params);
  } catch (e) {
    if (e.code !== 'LOCKED') throw e;
    await ensureUnlocked(a);
    return a.call(method, params);
  }
}

async function ensureUnlocked(a = null) {
  a ||= await agent();
  const st = await a.call('status');
  if (!st.initialized) {
    die(`No vault yet. Create one with ${c.bold('nspm init')}.`);
  }
  if (!st.locked) return;
  for (let i = 0; i < 3; i++) {
    const pw = await promptHidden('Master password: ');
    try {
      await a.call('vault.unlock', { password: pw });
      return;
    } catch (e) {
      if (e.code !== 'WRONG_PASSWORD' || !process.stdin.isTTY) die(e.message);
      info(c.red('Wrong password, try again.'));
    }
  }
  die('Too many attempts');
}

function pickOne(entries, query) {
  if (!entries.length) die(`Nothing matches "${query}"`);
  if (entries.length > 1) {
    const exact = entries.filter((e) => e.title.toLowerCase() === String(query).toLowerCase() || e.envName === query);
    if (exact.length === 1) return exact[0];
    info(c.dim(`${entries.length} matches, using "${entries[0].title}"${entries[0].username ? ` (${entries[0].username})` : ''}. Refine the query to pick another.`));
  }
  return entries[0];
}

function typeFilter(t) {
  if (!t) return undefined;
  return { key: 'apikey', keys: 'apikey', apikey: 'apikey', login: 'login', logins: 'login', note: 'note', notes: 'note' }[t] || die(`Unknown type ${t}`);
}

function list(v) {
  return v === undefined ? [] : [].concat(v).flatMap((x) => String(x).split(',')).filter(Boolean);
}

function output(value, { copy, clearAfter = 30, label = 'Value' }) {
  if (copy) {
    if (copyToClipboard(value, clearAfter)) return info(c.green('✓ ') + `${label} copied — clipboard clears in ${clearAfter}s`);
    info(c.yellow('No clipboard tool found (install xclip, xsel or wl-clipboard); printing instead.'));
  }
  process.stdout.write(value + (process.stdout.isTTY ? '\n' : ''));
}

// --- environment resolution for run/env --------------------------------------------------

async function buildEnv(args, base = {}) {
  const env = {};
  const files = list(args.e ?? args['env-file']);
  if (!files.length && fs.existsSync('.env.nspm')) files.push('.env.nspm');
  for (const f of files) {
    if (!fs.existsSync(f)) die(`Env file not found: ${f}`);
    for (const { key, value } of parseDotenv(fs.readFileSync(f, 'utf8'))) env[key] = value;
  }
  for (const project of list(args.p ?? args.project)) {
    Object.assign(env, (await call('dev.secrets', { project })).vars);
  }
  // References may also live in the inherited environment (e.g. CI or shell profile).
  for (const [k, v] of Object.entries(base)) if (hasReference(v) && !(k in env)) env[k] = v;
  const refs = [];
  for (const v of Object.values(env)) for (const r of findReferences(v)) refs.push(r);
  if (refs.length) {
    const unique = [...new Map(refs.map((r) => [r.raw, r])).values()];
    const { values } = await call('dev.resolve', { refs: unique.map(({ item, field }) => ({ item, field })) });
    const map = new Map(unique.map((r, i) => [r.raw, values[i]]));
    for (const k of Object.keys(env)) env[k] = await substitute(env[k], async (r) => map.get(r.raw));
  }
  return env;
}

// --- commands ----------------------------------------------------------------------------

const commands = {
  async help() {
    console.log(HELP);
  },

  async version() {
    console.log(VERSION);
  },

  async status() {
    const st = await (await agent()).call('status');
    if (!st.initialized) return info(`No vault yet — run ${c.bold('nspm init')}`);
    const lock = st.locked ? c.yellow('locked') : c.green('unlocked');
    info(`Vault ${lock}  ${c.dim(st.vaultPath)}`);
    if (st.stats) {
      const s = st.stats;
      info(`${s.byType.login} logins · ${s.byType.apikey} API keys · ${s.byType.note} notes${s.reused.length ? c.yellow(` · ${s.reused.length} reused passwords`) : ''}`);
    }
    info(`Sync: ${st.sync.enabled ? `on (${st.sync.url}${st.sync.lastError ? c.red(' — ' + st.sync.lastError) : ''})` : 'off (local only)'}`);
  },

  async init() {
    const a = await agent();
    const st = await a.call('status');
    if (st.initialized) die(`A vault already exists at ${st.vaultPath}`);
    info(c.bold('Create your vault') + c.dim('  — the master password is the only thing you need to remember.'));
    info(c.dim('It cannot be recovered. Tip: a passphrase like ') + generate({ mode: 'passphrase', words: 5 }) + c.dim(' works well.'));
    const pw = await promptHidden('New master password: ');
    if (pw.length < 8) die('Use at least 8 characters');
    const s = estimateStrength(pw);
    if (s.score < 2) info(c.yellow(`That's ${s.label.toLowerCase()}: ${s.warnings[0] || 'consider something longer'}`));
    if (process.stdin.isTTY) {
      const again = await promptHidden('Repeat it: ');
      if (again !== pw) die('Passwords do not match');
    }
    await a.call('vault.init', { password: pw });
    info(c.green('✓ ') + `Vault created at ${st.vaultPath}`);
    info(`Next: ${c.bold('nspm browser install')} for autofill, ${c.bold('nspm ui')} to open the app.`);
  },

  async unlock() {
    await ensureUnlocked();
    info(c.green('✓ ') + 'Unlocked');
  },

  async lock() {
    await (await agent()).call('vault.lock');
    info(c.green('✓ ') + 'Locked');
  },

  async passwd() {
    await ensureUnlocked();
    const current = await promptHidden('Current master password: ');
    const next = await promptHidden('New master password: ');
    if (process.stdin.isTTY && (await promptHidden('Repeat it: ')) !== next) die('Passwords do not match');
    await call('vault.changePassword', { current, next });
    info(c.green('✓ ') + 'Master password changed');
  },

  async gen(args) {
    const opts = {};
    if (args.words) Object.assign(opts, { mode: 'passphrase', words: args.words === true ? 5 : +args.words });
    if (args.pin) Object.assign(opts, { mode: 'pin', length: args.pin === true ? 6 : +args.pin });
    if (args.l || args.length) opts.length = +(args.l || args.length);
    for (const k of ['symbols', 'digits', 'upper', 'lower']) if (args[k] === false) opts[k] = false;
    if (args.ambiguous) opts.avoidAmbiguous = false;
    if (args.sep) opts.separator = args.sep;
    const count = +(args.n || 1);
    const pws = Array.from({ length: count }, () => generate(opts));
    if (count === 1) return output(pws[0], { copy: args.c || args.copy, label: `Password (${Math.round(entropyOf(opts))} bits)` });
    console.log(pws.join('\n'));
  },

  async ls(args) {
    const { entries } = await call('entries.list', { query: args._.join(' '), type: typeFilter(args.type || args.t), tag: args.tag });
    if (args.json) return console.log(JSON.stringify(entries, null, 2));
    if (!entries.length) return info(c.dim('No entries'));
    const width = Math.min(36, Math.max(...entries.map((e) => e.title.length)));
    for (const e of entries) {
      const kind = e.type === 'apikey' ? c.cyan('key  ') : e.type === 'note' ? c.dim('note ') : '     ';
      const detail = e.type === 'apikey' ? `${e.envName}  ${c.dim(e.masked)}` : e.type === 'login' ? `${e.username || ''}  ${c.dim(e.host || '')}` : '';
      const tags = e.tags?.length ? c.dim('  #' + e.tags.join(' #')) : '';
      console.log(`${kind}${e.title.padEnd(width).slice(0, width)}  ${detail}${tags}`);
    }
  },

  async get(args) {
    const [query, field = ''] = args._;
    if (!query) die('Usage: nspm get <query> [field]');
    const { entries } = await call('entries.list', { query, type: typeFilter(args.type) });
    const e = pickOne(entries, query);
    const ref = { item: e.id, field };
    const { values } = await call('dev.resolve', { refs: [ref] });
    if (args.json) return console.log(JSON.stringify((await call('entries.get', { id: e.id })).entry, null, 2));
    const settings = (await call('settings.get')).settings;
    output(values[0], { copy: args.c || args.copy, clearAfter: settings.clipboardClearSeconds, label: `${e.title} ${field || (e.type === 'apikey' ? 'secret' : 'password')}` });
  },

  async ref(args) {
    const [query, field = ''] = args._;
    if (!query) die('Usage: nspm ref <query> [field]');
    const { entries } = await call('entries.list', { query });
    const e = pickOne(entries, query);
    console.log(makeReference(e.title, field || (e.type === 'apikey' ? 'secret' : 'password')));
  },

  async add(args) {
    const [kind, name] = args._;
    if (kind === 'login') {
      if (!name) die('Usage: nspm add login <url> [-u user] [--generate]');
      const username = args.u || args.username || (process.stdin.isTTY ? await prompt('Username:') : '');
      let password;
      if (args.generate || args.g) password = generate((await call('settings.get')).settings.generator);
      else if (!process.stdin.isTTY) password = (await readStdin()).replace(/\r?\n$/, '');
      else password = (await promptHidden('Password (empty = generate): ')) || generate((await call('settings.get')).settings.generator);
      const { entry } = await call('entries.create', { entry: { type: 'login', url: name, username, password, title: args.title, tags: args.tag } });
      info(c.green('✓ ') + `Saved ${entry.title}${username ? ` (${username})` : ''}`);
      if (args.generate || args.g || args.c) output(password, { copy: true, label: 'Password' });
      return;
    }
    if (kind === 'key' || kind === 'apikey' || kind === 'secret') {
      if (!name) die('Usage: nspm add key <NAME> [--project p] [--service s]   (secret from stdin or prompt)');
      const secret = process.stdin.isTTY ? await promptHidden(`Value for ${name}: `) : (await readStdin()).trim();
      if (!secret) die('Empty secret');
      const project = args.p || args.project;
      const { entry } = await call('entries.create', {
        entry: { type: 'apikey', title: args.title || (project ? `${project} ${name}` : name), envName: name, secret, service: args.service, tags: list(project), urls: list(args.url), notes: args.notes },
      });
      info(c.green('✓ ') + `Saved ${entry.title} → ${c.bold(`nspm://${entry.title}/secret`)}`);
      return;
    }
    if (kind === 'note') {
      const text = process.stdin.isTTY ? await prompt('Note:') : await readStdin();
      const { entry } = await call('entries.create', { entry: { type: 'note', title: name, notes: text } });
      info(c.green('✓ ') + `Saved note ${entry.title}`);
      return;
    }
    die('Usage: nspm add login|key|note ...');
  },

  async rm(args) {
    const query = args._.join(' ');
    if (!query) die('Usage: nspm rm <query>');
    const e = pickOne((await call('entries.list', { query })).entries, query);
    if (process.stdin.isTTY && !args.y) {
      const ok = await prompt(`Move "${e.title}"${e.username ? ` (${e.username})` : ''} to trash? [Y/n]`);
      if (/^n/i.test(ok)) return;
    }
    await call('entries.delete', { id: e.id });
    info(c.green('✓ ') + `Moved to trash (nspm restore "${e.title}" brings it back within 30 days)`);
  },

  async trash(args) {
    if (args.empty) {
      const { entries } = await call('entries.list', { trash: true });
      if (!entries.length) return info(c.dim('Trash is empty'));
      if (process.stdin.isTTY && !args.y) {
        const ok = await prompt(`Permanently delete ${entries.length} trashed ${entries.length === 1 ? 'entry' : 'entries'}? [y/N]`);
        if (!/^y/i.test(ok)) return;
      }
      const { purged } = await call('entries.emptyTrash');
      return info(c.green('✓ ') + `Deleted ${purged} ${purged === 1 ? 'entry' : 'entries'} for good`);
    }
    const { entries } = await call('entries.list', { query: args._.join(' '), trash: true });
    if (args.json) return console.log(JSON.stringify(entries, null, 2));
    if (!entries.length) return info(c.dim('Trash is empty'));
    const width = Math.min(36, Math.max(...entries.map((e) => e.title.length)));
    for (const e of entries) {
      const detail = e.type === 'apikey' ? e.envName || '' : e.username || '';
      console.log(`${e.title.padEnd(width).slice(0, width)}  ${detail}  ${c.dim(`deleted ${new Date(e.deleted).toLocaleDateString()}`)}`);
    }
    info(c.dim(`Restore with: nspm restore <query>   —   empty with: nspm trash --empty`));
  },

  async restore(args) {
    const query = args._.join(' ');
    if (!query) die('Usage: nspm restore <query>');
    const e = pickOne((await call('entries.list', { query, trash: true })).entries, query);
    await call('entries.restore', { id: e.id });
    info(c.green('✓ ') + `Restored ${e.title}${e.username ? ` (${e.username})` : ''}`);
  },

  async edit(args) {
    const query = args._.join(' ');
    if (!query) die('Usage: nspm edit <query> [--title t] [-u user] [--url u] [--tag t] [--notes n] [--password] [--totp uri|secret]');
    const e = pickOne((await call('entries.list', { query })).entries, query);
    const patch = {};
    if (args.title !== undefined) patch.title = String(args.title);
    if (args.u !== undefined || args.username !== undefined) patch.username = String(args.u ?? args.username);
    if (args.url !== undefined) patch.urls = list(args.url);
    if (args.tag !== undefined) patch.tags = list(args.tag);
    if (args.notes !== undefined) patch.notes = String(args.notes);
    // --totp <otpauth URI | base32 secret>; --totp "" or --no-totp removes it.
    if (args.totp !== undefined) patch.totp = args.totp === true || args.totp === false ? '' : String(args.totp);
    if (args.password || args.secret) {
      const key = e.type === 'apikey' ? 'secret' : 'password';
      const value = process.stdin.isTTY ? await promptHidden(`New ${key} for ${e.title} (empty = generate): `) : (await readStdin()).replace(/\r?\n$/, '');
      patch[key] = value || generate((await call('settings.get')).settings.generator);
    }
    if (!Object.keys(patch).length) die('Nothing to change. Pass --title, -u, --url, --tag, --notes, --totp or --password.');
    const { entry } = await call('entries.update', { id: e.id, patch });
    info(c.green('✓ ') + `Updated ${entry.title} (${Object.keys(patch).join(', ')})`);
  },

  async totp(args) {
    const query = args._.join(' ');
    if (!query) die('Usage: nspm totp <query> [-c]');
    const { entries } = await call('entries.list', { query, type: 'login' });
    const withCode = entries.filter((e) => e.hasTotp);
    if (!withCode.length && entries.length) die(`No two-factor secret on ${entries[0].title}. Add one with: nspm edit "${entries[0].title}" --totp <otpauth-uri|secret>`);
    const e = pickOne(withCode, query);
    const { code, expiresAt } = await call('totp.code', { id: e.id });
    const left = Math.max(1, Math.ceil((expiresAt - Date.now()) / 1000));
    if (args.json) return console.log(JSON.stringify({ code, expiresAt, secondsLeft: left }));
    const settings = (await call('settings.get')).settings;
    output(code, { copy: args.c || args.copy, clearAfter: settings.clipboardClearSeconds, label: `${e.title} 2FA code` });
    info(c.dim(`valid for ${left}s`));
  },

  async fav(args) {
    const query = args._.join(' ');
    if (!query) die('Usage: nspm fav <query>');
    const e = pickOne((await call('entries.list', { query })).entries, query);
    const { entry } = await call('entries.update', { id: e.id, patch: { favorite: !e.favorite } });
    info(c.green('✓ ') + `${entry.title} is ${entry.favorite ? 'now a favorite' : 'no longer a favorite'}`);
  },

  async history(args) {
    const query = args._.join(' ');
    if (!query) die('Usage: nspm history <query> [--show]');
    const picked = pickOne((await call('entries.list', { query })).entries, query);
    const { entry } = await call('entries.get', { id: picked.id });
    const hist = entry.history || [];
    if (args.json) return console.log(JSON.stringify(hist, null, 2));
    if (!hist.length) return info(c.dim(`No previous ${entry.type === 'apikey' ? 'secrets' : 'passwords'} for ${entry.title}`));
    const mask = (v) => `${'•'.repeat(Math.min(16, v.length))} (${v.length} chars)`;
    for (const h of hist) console.log(`${new Date(h.changedAt).toLocaleString()}  ${args.show ? h.value : c.dim(mask(h.value))}`);
    if (!args.show) info(c.dim('Values are masked; add --show to print them.'));
  },

  async import(args) {
    const file = args._[0];
    if (!file) die('Usage: nspm import <file.csv|file.json>');
    const res = await call('import', { text: fs.readFileSync(file, 'utf8'), filename: path.basename(file) });
    info(c.green('✓ ') + `Imported ${res.imported} entries (${res.format})${res.duplicates ? `, ${res.duplicates} duplicates skipped` : ''}${res.skipped ? `, ${res.skipped} empty rows skipped` : ''}`);
    if (/\.csv$/i.test(file)) info(c.yellow('Delete the CSV now — it contains your passwords in plain text: ') + file);
  },

  async export(args) {
    const res = await call('export', { format: args.csv ? 'csv' : 'json' });
    const out = args.o || args.output;
    if (out) {
      fs.writeFileSync(out, res.text, { mode: 0o600 });
      info(c.green('✓ ') + `Exported to ${out} ` + c.yellow('(unencrypted — keep it safe)'));
    } else process.stdout.write(res.text);
  },

  async run(args) {
    if (!args.rest.length) die('Usage: nspm run [-p project] [-e file] -- <command> [args...]');
    const env = await buildEnv(args, process.env);
    const count = Object.keys(env).length;
    if (!args.quiet && !args.q) info(c.dim(`nspm: injecting ${count} variable${count === 1 ? '' : 's'}`));
    const child = spawn(args.rest[0], args.rest.slice(1), { stdio: 'inherit', env: { ...process.env, ...env }, shell: process.platform === 'win32' });
    const forward = (sig) => child.kill(sig);
    process.on('SIGINT', forward);
    process.on('SIGTERM', forward);
    child.on('error', (e) => fail(`${args.rest[0]}: ${e.message}`, 127));
    child.on('exit', (code, sig) => process.exit(code ?? (sig ? 128 : 1)));
  },

  async env(args) {
    const env = await buildEnv(args, {});
    process.stdout.write(serialize(env, args.format || (args.json ? 'json' : 'dotenv')));
  },

  async 'import-env'(args) {
    const file = args._[0] || '.env';
    if (!fs.existsSync(file)) die(`File not found: ${file}`);
    const project = args.p || args.project || path.basename(process.cwd());
    const vars = parseDotenv(fs.readFileSync(file, 'utf8'));
    const res = await call('dev.importEnv', { vars, project, all: !!args.all });
    const out = args.w || args.write || '.env.nspm';
    const lines = [`# Generated by nspm import-env from ${path.basename(file)}. Safe to commit: secrets live in your vault.`, `# Run your app with:  nspm run -- <command>`];
    for (const { key, value } of vars) lines.push(`${key}=${res.refs[key] || serialize({ [key]: value }).trim().slice(key.length + 1)}`);
    fs.writeFileSync(out, lines.join('\n') + '\n');
    info(c.green('✓ ') + `${res.created} secrets stored in the vault (project "${project}")${res.reused ? `, ${res.reused} already there` : ''}`);
    const plain = vars.filter((v) => !res.refs[v.key]).map((v) => v.key);
    if (plain.length) info(c.dim(`Kept as plain values (not secret-looking): ${plain.join(', ')}  — use --all to store everything`));
    info(`Wrote ${c.bold(out)} with references. Now: ${c.bold('nspm run -- npm start')}  and remove ${file} once it works.`);
    if (fs.existsSync('.gitignore') && !/^\.env$/m.test(fs.readFileSync('.gitignore', 'utf8'))) info(c.yellow(`Note: ${file} is not in .gitignore`));
  },

  async ui() {
    const { url } = await (await agent()).call('ui.session');
    if (!openUrl(url)) console.log(url);
    else info(c.green('✓ ') + 'Opened the vault in your browser');
  },

  async browser(args) {
    const sub = args._[0] || 'install';
    const { installNativeHost, uninstallNativeHost, EXTENSION_DIR, EXTENSION_ID } = await import('../native/install.js');
    if (sub === 'path') return console.log(EXTENSION_DIR);
    if (sub === 'uninstall') {
      const removed = uninstallNativeHost();
      return info(removed.length ? c.green('✓ ') + `Removed ${removed.length} registrations` : 'Nothing to remove');
    }
    if (sub !== 'install') die('Usage: nspm browser install|uninstall|path');
    const res = installNativeHost({ browsers: list(args.browser), extensionIds: list(args['extension-id']), profileDirs: list(args['profile-dir']) });
    if (!res.results.length) info(c.yellow('No Chromium-based browser profile found. Use --browser brave,chrome,chromium,edge,vivaldi to force.'));
    for (const r of res.results) info(`${r.ok ? c.green('✓') : c.red('✗')} ${r.browser.padEnd(12)} ${c.dim(r.location)}${r.error ? ' ' + r.error : ''}`);
    info('');
    info(`Load the extension: open ${c.bold('chrome://extensions')} (or brave://extensions), enable Developer mode,`);
    info(`click "Load unpacked" and choose ${c.bold(EXTENSION_DIR)}`);
    info(c.dim(`Extension ID ${EXTENSION_ID}. Restart the browser if it was already running.`));
  },

  async sync(args) {
    const sub = args._[0] || 'status';
    const a = await agent();
    try {
      if (sub === 'setup') {
        const [, url, token] = args._;
        if (!url || !token) die('Usage: nspm sync setup <server-url> <account-token>');
        await ensureUnlocked(a);
        try {
          await a.call('sync.configure', { url, token });
        } catch (e) {
          if (e.code !== 'NEEDS_PASSWORD') throw e;
          info('This account already has a synced vault. Linking this device merges both.');
          await a.call('sync.now', { password: await promptHidden('Master password of the synced vault: ') });
        }
        info(c.green('✓ ') + 'Sync is on. Everything is encrypted before it leaves this device.');
      } else if (sub === 'now') {
        await ensureUnlocked(a);
        try {
          await a.call('sync.now');
        } catch (e) {
          if (e.code !== 'NEEDS_PASSWORD') throw e;
          await a.call('sync.now', { password: await promptHidden('Master password of the synced vault: ') });
        }
        info(c.green('✓ ') + 'Synced');
      } else if (sub === 'off') {
        await a.call('sync.disable');
        info(c.green('✓ ') + 'Sync turned off. Your vault stays on this device.');
      } else {
        const s = await a.call('sync.status');
        if (!s.enabled) return info('Sync is off — your vault is local only. NSPM Pro adds end-to-end encrypted sync: nspm sync setup <url> <token>');
        info(`Sync on: ${s.url}${s.account ? ` (${s.account})` : ''}`);
        info(`Last sync: ${s.lastSyncAt ? new Date(s.lastSyncAt).toLocaleString() : 'never'}${s.lastError ? c.red('  ' + s.lastError) : ''}`);
      }
    } catch (e) {
      die(e);
    }
  },

  async agent(args) {
    const sub = args._[0];
    const p = paths();
    const stop = async () => {
      const a = readJson(p.agent);
      if (!a?.pid) return false;
      try {
        process.kill(a.pid, 'SIGTERM');
      } catch {
        return false;
      }
      // Wait for the port to close so a restart does not race the old process.
      for (let i = 0; i < 50 && (await ping(a)); i++) await new Promise((r) => setTimeout(r, 100));
      return true;
    };
    if (sub === 'status') {
      const a = readJson(p.agent);
      const alive = a?.port ? await ping(a) : false;
      if (!alive) return info(`Agent is not running ${c.dim(`(starts on demand; ${p.agent})`)}`);
      let health = {};
      try {
        health = await (await fetch(`http://127.0.0.1:${a.port}/health`, { signal: AbortSignal.timeout(1500) })).json();
      } catch {}
      info(`Agent running  pid ${a.pid}  port ${a.port}  version ${health.version || a.version || '?'}${a.version && health.version && a.version !== health.version ? c.yellow(` (agent.json says ${a.version})`) : ''}`);
      if (health.version && health.version !== VERSION) info(c.yellow(`CLI is ${VERSION}; run nspm agent restart to pick up the new version.`));
      info(c.dim(`Log: ${p.log}`));
      return;
    }
    if (sub === 'stop') return info((await stop()) ? c.green('✓ ') + 'Agent stopped' : 'Agent is not running');
    if (sub === 'restart') {
      const was = await stop();
      startAgentProcess(p);
      const deadline = Date.now() + 10000;
      let a;
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 100));
        a = readJson(p.agent);
        if (a?.port && (await ping(a))) return info(c.green('✓ ') + `Agent ${was ? 'restarted' : 'started'} (pid ${a.pid}, port ${a.port})`);
      }
      die(`The nspm agent did not start (see ${p.log})`);
    }
    if (sub) die('Usage: nspm agent [status|stop|restart]');
    await runAgent({});
  },

  async 'native-host'() {
    const { runNativeHost } = await import('../native/host.js');
    await runNativeHost();
  },

  async 'sync-server'(args) {
    const { createSyncServer, SyncStore } = await import('../sync-server/server.js');
    const dir = args.data || process.env.NSPM_SYNC_DATA || path.join(process.cwd(), 'nspm-sync-data');
    if (args._[0] === 'add-account') {
      const email = args._[1] || die('Usage: nspm sync-server add-account <email> [--months 12]');
      const r = new SyncStore(dir).upsertAccount({ email, months: +(args.months || 12) });
      info(`Account ${email} active until ${new Date(r.paidUntil).toLocaleDateString()}`);
      console.log(r.token);
      return;
    }
    const port = +(args.port || process.env.PORT || 8787);
    const server = createSyncServer({ dir });
    server.listen(port, args.host || '0.0.0.0', () => info(`nspm sync server on :${port}, data in ${dir} ${c.dim('(put it behind HTTPS)')}`));
  },
};

const ALIASES = { otp: 'totp', '2fa': 'totp', favorite: 'fav', star: 'fav', hist: 'history', undelete: 'restore', update: 'edit', list: 'ls', search: 'ls', generate: 'gen', g: 'gen', open: 'ui', app: 'ui', remove: 'rm', delete: 'rm', '-h': 'help', '--help': 'help', '-v': 'version', '--version': 'version', exec: 'run' };

export async function main(argv) {
  let [cmd, ...rest] = argv;
  cmd = ALIASES[cmd] || cmd || 'help';
  const fn = Object.hasOwn(commands, cmd) ? commands[cmd] : null;
  const args = parseArgs(rest, { boolean: ['c', 'copy', 'json', 'csv', 'all', 'y', 'g', 'generate', 'q', 'quiet', 'ambiguous', 'empty', 'show', 'password', 'secret'] });
  try {
    if (!fn) die(`Unknown command "${cmd}". Run nspm help.`);
    await fn(args);
  } catch (e) {
    if (e.code === 'EXIT') return; // die() already printed and scheduled the exit
    if (e.code !== 'CANCELLED') return fail(e.message);
    process.exitCode = 130;
  }
  if (LONG_RUNNING.has(cmd)) return;
  // Nothing in a short-lived command keeps the event loop alive (the agent client has no
  // persistent handles; clipboard/open helpers are detached and unref'd), so the process ends
  // on its own once stdout/stderr are drained. Wait for that drain before arming a last-resort
  // exit, so output to a pipe is never truncated (pipes are asynchronous on Windows).
  await flushStdio();
  setTimeout(() => process.exit(process.exitCode || 0), 1000).unref();
}

const LONG_RUNNING = new Set(['agent', 'native-host', 'sync-server', 'run']);
