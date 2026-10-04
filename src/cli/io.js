// Terminal helpers: hidden password prompts, colours, clipboard, opening URLs.

import { spawn, spawnSync } from 'node:child_process';
import readline from 'node:readline';

const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const wrap = (code) => (s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : String(s));
export const c = { dim: wrap('2'), bold: wrap('1'), green: wrap('32'), red: wrap('31'), yellow: wrap('33'), cyan: wrap('36') };

/**
 * Print an error and end the process with `code`. The exit waits for stderr to be flushed
 * (pipes are asynchronous on some platforms), so this throws an ExitSignal to stop the
 * caller; main() swallows it. Pass an Error to rethrow an ExitSignal untouched.
 */
export function die(msg, code = 1) {
  if (msg?.code === 'EXIT') throw msg;
  fail(msg, code);
  throw Object.assign(new Error(String(msg?.message ?? msg)), { code: 'EXIT', exitCode: code });
}

/** Like die() but returns: print the error and exit once stderr has been flushed. */
export function fail(msg, code = 1) {
  process.exitCode = code;
  process.stderr.write(c.red('✗ ') + (msg?.message ?? msg) + '\n', () => process.exit(code));
}

/** Resolve once everything queued on stdout/stderr has reached the OS. */
export function flushStdio() {
  return Promise.all([process.stdout, process.stderr].map((s) => new Promise((r) => s.write('', r))));
}

export function info(msg) {
  process.stderr.write(msg + '\n');
}

// Piped stdin is read once and handed out line by line (several prompts can share it).
let pipedLines = null;
async function readLine() {
  if (!pipedLines) pipedLines = (await readStdin()).split(/\r?\n/);
  return pipedLines.shift() ?? '';
}

export async function readStdin() {
  const chunks = [];
  for await (const ch of process.stdin) chunks.push(ch);
  return Buffer.concat(chunks).toString('utf8');
}

/** Prompt without echo. Falls back to reading a line from piped stdin. */
export function promptHidden(question) {
  if (!process.stdin.isTTY) return readLine();
  return new Promise((resolve, reject) => {
    process.stderr.write(question);
    const stdin = process.stdin;
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');
    let buf = '';
    const onData = (s) => {
      for (const ch of s) {
        if (ch === '\r' || ch === '\n') {
          done();
          process.stderr.write('\n');
          return resolve(buf);
        }
        if (ch === '\u0003') {
          done();
          process.stderr.write('\n');
          return reject(Object.assign(new Error('Cancelled'), { code: 'CANCELLED' }));
        }
        if (ch === '\u007f' || ch === '\b') buf = buf.slice(0, -1);
        else if (ch === '\u0015') buf = ''; // Ctrl+U clears the line
        else if (ch === '\u0017') buf = buf.replace(/\S*\s*$/, ''); // Ctrl+W deletes the last word
        else if (ch >= ' ') buf += ch;
      }
    };
    const done = () => {
      stdin.removeListener('data', onData);
      stdin.setRawMode(false);
      stdin.pause();
    };
    stdin.on('data', onData);
  });
}

export function prompt(question, def = '') {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    rl.question(question + (def ? c.dim(` (${def}) `) : ' '), (a) => {
      rl.close();
      resolve(a.trim() || def);
    });
  });
}

function has(cmd) {
  const r = spawnSync(process.platform === 'win32' ? 'where' : 'which', [cmd], { stdio: 'ignore' });
  return r.status === 0;
}

function clipboardCommands() {
  if (process.platform === 'darwin') return { copy: ['pbcopy'], paste: ['pbpaste'] };
  if (process.platform === 'win32') return { copy: ['clip'], paste: ['powershell', '-NoProfile', '-Command', 'Get-Clipboard'] };
  if (process.env.WAYLAND_DISPLAY && has('wl-copy')) return { copy: ['wl-copy'], paste: ['wl-paste', '-n'] };
  if (has('xclip')) return { copy: ['xclip', '-selection', 'clipboard'], paste: ['xclip', '-selection', 'clipboard', '-o'] };
  if (has('xsel')) return { copy: ['xsel', '-b', '-i'], paste: ['xsel', '-b', '-o'] };
  return null;
}

/** Copy text to the system clipboard and clear it again after `clearAfter` seconds. */
export function copyToClipboard(text, clearAfter = 30) {
  const cmds = clipboardCommands();
  if (!cmds) return false;
  const r = spawnSync(cmds.copy[0], cmds.copy.slice(1), { input: text });
  if (r.status !== 0) return false;
  if (clearAfter > 0) {
    // A tiny detached process clears the clipboard later, but only if it still holds our value.
    const script = `
      const { spawnSync } = require('node:child_process');
      setTimeout(() => {
        const cur = spawnSync(${JSON.stringify(cmds.paste[0])}, ${JSON.stringify(cmds.paste.slice(1))}).stdout?.toString().replace(/\\r?\\n$/, '');
        if (cur === process.env.NSPM_CLIP) spawnSync(${JSON.stringify(cmds.copy[0])}, ${JSON.stringify(cmds.copy.slice(1))}, { input: '' });
      }, ${Math.round(clearAfter * 1000)});`;
    const child = spawn(process.execPath, ['-e', script], { detached: true, stdio: 'ignore', windowsHide: true, env: { NSPM_CLIP: text, PATH: process.env.PATH, SystemRoot: process.env.SystemRoot } });
    child.unref();
  }
  return true;
}

export function openUrl(url) {
  const [cmd, args] =
    process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['cmd', ['/c', 'start', '', url]] : ['xdg-open', [url]];
  try {
    const child = spawn(cmd, args, { detached: true, stdio: 'ignore', windowsHide: true });
    child.on('error', () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

/** Minimal argv parser: flags (--x, --x=y, -x y), positional args, and everything after "--". */
export function parseArgs(argv, { boolean = [], alias = {} } = {}) {
  const out = { _: [], rest: [] };
  for (let i = 0; i < argv.length; i++) {
    let a = argv[i];
    if (a === '--') {
      out.rest = argv.slice(i + 1);
      break;
    }
    if (a.startsWith('-') && a !== '-') {
      let key;
      let val;
      if (a.startsWith('--')) {
        [key, val] = a.slice(2).split(/=(.*)/s);
      } else {
        key = a.slice(1);
      }
      key = alias[key] || key;
      if (key.startsWith('no-') && val === undefined) {
        out[key.slice(3)] = false;
        continue;
      }
      if (val === undefined) {
        if (boolean.includes(key) || i + 1 >= argv.length || argv[i + 1].startsWith('-')) val = true;
        else val = argv[++i];
      }
      if (out[key] !== undefined && key !== '_') out[key] = [].concat(out[key], val);
      else out[key] = val;
    } else out._.push(a);
  }
  return out;
}
