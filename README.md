# NSPM — a password manager that doesn't suck

Modern, simple and fast. The things you do every day are one click (or one keystroke) away:

- **Generate** a strong password: it's always on screen, in the app's top bar and in the extension popup. Click it to copy.
- **Save** new logins and **password changes**: after you sign in or change a password, NSPM asks once. Tick “Remember for this site” and it never asks again.
- **Search** everything as you type, then press <kbd>Enter</kbd> to copy. Reused and weak passwords are flagged right in the list.

Your vault stays **on your device**. Optional end-to-end encrypted **sync is the paid Pro feature**.

---

## Quick start

```sh
npm i -g .                 # from this repo (Node 20+), gives you the `nspm` command
nspm init                  # create your vault (pick a master password)
nspm browser install       # connect Chrome / Brave / Chromium / Edge / Vivaldi
nspm ui                    # open the vault app
```

Then load the extension. Open `chrome://extensions` (or `brave://extensions`), turn on **Developer mode**, click **Load unpacked** and pick the folder that `nspm browser path` prints. Restart the browser once so it picks up the native host.

Coming from your browser's built-in password manager? Export the passwords there (Settings → Passwords → Export), then click **Import file…** in Settings or run `nspm import passwords.csv`. Bitwarden, 1Password and LastPass exports work too.

## In the browser

| Moment | What NSPM does |
| --- | --- |
| You focus a login field | Offers your saved logins for the site and fills the one you click. |
| You focus a "new password" field | Suggests a strong password and fills both fields (new + confirm) when you accept. |
| You submit a login or change a password | Offers **Save** for a new login or **Update** for a changed password. The prompt survives the page navigation that follows. |
| You copy an API key on a dashboard | Offers to save it as an API key (Stripe, GitHub, OpenAI, AWS, … are recognised). |

**Automatic or manual is your call, per site.** Each prompt has a *Remember for this site* checkbox:

- Accept + remember → it's done **automatically** on that site from now on (silent autofill, silent save, password filled straight in).
- *Not now* + remember → **manual only** on that site: no more prompts, but the key icon in the field, the popup and the shortcuts still work.

Defaults for all sites (*Ask each time / Automatically / Only when I ask*) and the list of remembered sites are in **Settings → Browser**. The popup shows the current site's rules as chips you can change in one click.

Shortcuts: <kbd>Ctrl/⌘+Shift+K</kbd> opens the popup, <kbd>Ctrl/⌘+Shift+L</kbd> fills the login, <kbd>Ctrl/⌘+Shift+9</kbd> generates and fills a password. The right-click menu has *Generate strong password*, *Fill login* and *Save as API key in NSPM*.

## In the vault app

- The search box has focus as soon as the app opens. <kbd>↑</kbd>/<kbd>↓</kbd> move through results, <kbd>Enter</kbd> copies the password, <kbd>Shift+Enter</kbd> copies the username.
- <kbd>Ctrl+N</kbd> creates a new entry with a strong password already filled in. <kbd>Ctrl+S</kbd> saves, <kbd>Ctrl+G</kbd> copies a fresh password, <kbd>Ctrl+L</kbd> locks.
- Edit any field in place. *Save* appears once something has changed.
- Every password change is kept in the entry's history, and deleted items go to a trash for 30 days, so nothing is lost by accident. The same from the terminal: `nspm history <query>`, `nspm trash`, `nspm restore <query>`.
- The clipboard clears itself after 30 seconds (configurable).

## Two-factor codes

Logins can carry their TOTP secret, so the second factor is as close as the password. When a site offers an authenticator app, pick "can't scan the code" and paste the `otpauth://` URI or the secret key into the login's **Two-factor (TOTP)** field (`nspm edit github --totp <uri|secret>` from the terminal). From then on:

- the app shows the current code with a countdown; <kbd>Ctrl+Enter</kbd> in the search box copies it, and logins with a code carry a **2FA** badge;
- the extension popup has a *Copy 2FA code* button, and filling a login copies the code and shows it in the page (and fills it when the page already asks for one);
- `nspm totp <query>` prints the code (`-c` copies it), and `nspm get <query> totp` or an `nspm://<entry>/totp` reference works anywhere a field does.

Imports pick secrets up automatically (Bitwarden's `login_totp` / `login.totp`, any CSV with a `totp` column), and the JSON export keeps them.

## For developers

API keys are a first-class entry type. Paste a key and NSPM detects the service and suggests the env var name (`sk_live_…` → Stripe, `STRIPE_SECRET_KEY`).

```sh
nspm import-env .env              # move secrets out of .env into the vault
                                  # writes .env.nspm with references, safe to commit:
                                  #   STRIPE_SECRET_KEY=nspm://myapp STRIPE_SECRET_KEY/secret
                                  #   PORT=3000
nspm run -- npm start             # run with the references resolved into env vars
nspm run -p myapp -- pytest       # inject every API key tagged with project "myapp"
nspm env -p myapp --format shell  # print them (dotenv | shell | json | powershell)
nspm add key OPENAI_API_KEY -p myapp < key.txt
nspm get "Stripe" -c              # copy a secret; the clipboard clears itself
nspm get github username          # any field, ready for $(...)
nspm gen -l 32 --no-symbols       # generator, no vault needed
nspm ref "Prod DB" password       # print a reference for a config file
nspm edit github -u octo --tag work --password   # change fields; --password prompts (hidden)
nspm fav github                   # toggle favorite
```

A reference has the form `nspm://<title | id | ENV_NAME>/<field>`. It can also sit inside a larger value: `DATABASE_URL=postgres://app:${nspm://Prod DB/password}@db:5432/app`.

## Sync (NSPM Pro)

By default nothing leaves your machine. With Pro you can sync between devices. Encryption is end-to-end: the server stores the same encrypted vault file that sits on your disk, and devices merge changes locally after decrypting them. Concurrent edits are merged per entry (last writer wins), and both passwords are kept in the history.

```sh
nspm sync setup https://sync.example.com <account-token>
nspm sync now | status | off
```

Running the service yourself (put it behind HTTPS):

```sh
nspm sync-server --port 8787 --data /var/lib/nspm-sync
nspm sync-server add-account you@example.com --months 12 --data /var/lib/nspm-sync   # prints a token
```

The server refuses sync (HTTP 402) for accounts without an active Pro plan. The `POST /v1/admin/accounts` endpoint, guarded by `NSPM_SYNC_ADMIN_TOKEN`, is where a billing webhook extends plans.

## Security model

- **Encryption.** scrypt (N=2¹⁷, r=8, p=1) turns your master password into a key-encryption key. That key wraps a random 256-bit vault key, and the vault key encrypts the vault with AES-256-GCM (fresh IV on every save, vault ID as associated data). Changing the master password only re-wraps the vault key.
- **Agent.** A small background process (`nspm agent`, started automatically; `nspm agent status|stop|restart` manages it) holds the unlocked vault in memory and locks it after 15 idle minutes. It listens on `127.0.0.1` only. CLI and browser access needs a random token stored in an owner-only file. The vault app uses a one-time link that becomes an `HttpOnly; SameSite=Strict` cookie. Requests with a foreign `Host` header (DNS rebinding) or foreign `Origin` are refused, and repeated wrong passwords are slowed down.
- **Browser.** The extension reaches the agent only through native messaging, and the host manifest allows only NSPM's extension ID. Credentials are handed to a page only when the agent confirms the login belongs to that frame's site. Logins are matched by registrable domain, never from `https` to `http`, never across sites. In-page prompts render in a closed shadow DOM.
- **Files.** The vault (`vault.nspm`) and a one-step backup live in `~/.local/share/nspm` (Linux), `~/Library/Application Support/nspm` (macOS) or `%APPDATA%\nspm` (Windows). Set `NSPM_HOME` to move them.

## Project layout

```
bin/nspm.js            CLI entry
src/core/              vault model, crypto, generator, search, domain matching, importers, secret detection
src/agent/             local agent: HTTP JSON-RPC, auto-lock, sync client
src/native/            native-messaging host + installer for Chromium browsers (Linux, macOS, Windows)
src/sync-server/       the Pro sync service (zero-knowledge blob store)
src/cli/               commands
ui/                    vault web app (no build step, no dependencies)
extension/             Manifest V3 extension (popup, content script, service worker)
```

No runtime dependencies. `npm run build:ext` copies the browser-safe core modules into `extension/lib`.

## Development

```sh
npm test                 # unit + integration tests (core, agent, sync, CLI, native host)
npm run test:e2e         # real Chromium: extension + native host + agent, and the vault app
```

Playwright is a dev dependency, so after `npm install` the end-to-end tests only need a browser: `npx playwright install chromium`. Set `NSPM_E2E_SHOTS=/some/dir` to save a screenshot of every prompt.

## Troubleshooting

- **The extension says the app is not connected.** Run `nspm browser install` and restart the browser; the native host is registered per browser profile and the browser only reads it at startup.
- **Things feel stale after an upgrade** (old version in `nspm agent status`, missing commands in the app). The agent keeps running across upgrades: `nspm agent restart`.
- **The vault won't unlock after a crash or power loss.** Every save keeps the previous file as `vault.nspm.bak`; if `vault.nspm` is damaged the agent falls back to the backup automatically and says so in `agent.log`.
- **Something else.** `nspm agent status` prints the agent's log path; `NSPM_HOME` tells you where the files live.
