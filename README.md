# VaultKeys

**A private, local-first, client-side encrypted vault** for service-grouped logins, bank account details, and secure notes — with optional Google Drive backup that only your master password can unlock.

Everything is encrypted and decrypted **inside your browser**. There is no VaultKeys server, no account, no analytics, no telemetry, and no build step. The only things that ever leave your device are:

- the **encrypted vault envelope** (if you choose to back it up to Google Drive), and
- ordinary requests to load Google's sign-in script when you use Drive backup.

Your master password and plaintext items never leave the device.

> **Read this first**
> - There is **no password recovery**. If you forget your master password, your vault and every backup made with it are permanently unreadable — for you and for anyone else.
> - A backup needs **the master password that was active when it was made**. After you change your master password, older backups still open only with the old password.
> - This is a serious piece of software built with standard, well-reviewed primitives, but it has **not been independently security-audited**. Treat it accordingly and keep independent backups of anything critical.

---

## Quick start

Requirements: Python 3 (only to serve the static files) and a modern browser (Chrome, Edge, Firefox, or Safari).

| Platform | Command |
| --- | --- |
| Windows | Double-click `start.bat` (or `py -3 scripts\serve.py`) |
| macOS / Linux | `./start.sh` (or `python3 scripts/serve.py`) |
| Any static server | Serve this folder; see notes below |

Then open **http://localhost:8080/**.

- `scripts/serve.py` binds to `127.0.0.1` only, serves correct MIME types, disables caching, and adds `X-Content-Type-Options`, `Referrer-Policy`, and `X-Frame-Options` headers. Options: `--port 8090`, `--host`, `--no-browser`.
- **Do not open `index.html` via `file://`.** Browsers only expose the Web Crypto API, WASM, and service workers in a *secure context*: `http://localhost`, `http://127.0.0.1`, or **HTTPS**.
- No `npm install`, no bundler, no transpiler. `tests/unit.test.mjs` uses only Node's built-in test runner (Node 20+).

### Putting it on your phone (or any second device)

Host this same folder on any static HTTPS host — GitHub Pages, Cloudflare Pages, Netlify, etc. — and open that URL. The app uses relative paths, so it works from a sub-path too.

- A plain `http://192.168.x.x:8080` LAN address **will not work** for encryption or offline install, because browsers do not treat it as secure.
- Add the HTTPS origin to your Google OAuth client (below) if you want Drive backup there.
- The app is an installable PWA: use your browser's **Install app / Add to Home Screen** option.

---

## What it does

### Vault items

| Type | Fields |
| --- | --- |
| **Login** | Service or app (e.g. Gmail, Instagram, Claude), optional account tag or name (e.g. Mom, Dad, Wealthshri — Mutual fund account), username/email, password, website, notes |
| **Bank account** | Name, bank name, account holder, account number, IFSC/routing number, branch, customer ID/CRN, net-banking password, registered mobile, registered email, notes |
| **Secure note** | Name and multiline note body |

### Logins grouped by service

Logins are saved as individual encrypted items with a **service** field, and the **Logins** view groups them like pages in a diary:

- The Logins index lists every **service** (for example Gmail, Instagram, Claude) with its account count. Matching is case-insensitive, so "Gmail" and "gmail" share one page.
- Opening a service shows its accounts as a simple list: an optional **account tag or name** (for example "Mom", "Dad", or "Wealthshri — Mutual fund account") appears as the main label with the email ID smaller underneath. Accounts without a tag show just the email ID. Passwords are never shown on the page.
- **Add account** on a service page opens the login editor with that service prefilled.
- Selecting an account opens its detail modal, where the password is masked until you reveal or copy it. **Remove account** deletes that account from the service.
- Adding a login from anywhere else also asks for the service (with suggestions from your existing services), an optional account tag/name, and the email ID/username. The card title is the tag if set, otherwise the email ID/username; the subtitle shows the service and website.
- Accounts stay grouped under their service. For a company with logins on several platforms, use a tag such as "Wealthshri — Mutual fund account" on each account under its own service (Gmail, etc.).

### Other features

- **Search** across usernames, service names, type labels, and all item fields while unlocked; filter by favorites or type; sort by last updated, name, or date created.
- **Favorites** to pin important items.
- **Show / hide** secrets in detail and editor views; **copy** buttons for single fields.
- **Password strength meter** while typing a password in the editor and when creating or changing the master password.

### Removed for now

- **Authenticator / TOTP** — the authenticator item type, live codes, `otpauth://` handling, and the `js/totp.js` module were removed. Legacy `authenticator` items found in older vaults or backups are skipped safely when the vault is loaded.
- **Password generator** — the generator view and editor "generate" buttons were removed. The strength meter stays.

### Safety features

- **Automatic lock** after a configurable period of inactivity (1, 5, 15, 30, or 60 minutes, or never; default 5). Locking wipes the vault key from memory, clears any armed clipboard, closes dialogs, and drops the Google Drive session.
- **Clipboard auto-clear** after 10, 20, 30 (default), or 60 seconds, or never. Locking also clears the clipboard immediately if VaultKeys armed it. This is best-effort: some clipboard managers and operating systems keep their own history.
- **Encrypted export / restore from file** (`.svault` / `.json`) for offline backups.
- **Change master password** re-wraps your vault key with a fresh salt; your existing ciphertext does not need to be re-encrypted. Older backups keep needing the old password.
- **No plaintext at rest**: `localStorage` contains only the encrypted envelope and non-secret preferences (theme-free options, your Google OAuth Client ID, and Drive sync metadata).

---

## Google Drive backup (optional)

VaultKeys can keep **one encrypted backup file** in the hidden **app data folder** of *your own* Google Drive.

- Scope requested: `https://www.googleapis.com/auth/drive.appdata` only. VaultKeys cannot see, list, or modify anything else in your Drive.
- File name: `ciphernest-backup.json` — an exact copy of the encrypted vault envelope. Google only ever stores ciphertext. (The filename is kept from the earlier CipherNest branding so existing Drive backups keep working.)
- Authentication uses Google Identity Services' token flow with **your own OAuth Client ID**. The access token is kept **in memory only** (never in localStorage) and is short-lived; there is no refresh token.
- Pop-up blockers can stop Google's sign-in window, so allow pop-ups for the site.

### One-time setup (your own Google Cloud project, free)

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and create or select a project.
2. Enable the **Google Drive API** (APIs & Services → Library).
3. Configure the **OAuth consent screen** as *External*. While the app is in *Testing*, add your own Google account as a test user. (No refresh token is requested, so the testing-mode 7-day token expiry is not an issue.)
4. Create an OAuth client ID of type **Web application** and add every origin you will open VaultKeys from under **Authorized JavaScript origins**, for example:
   - `http://localhost:8080`
   - `https://your-name.github.io` (if you host it there)
   
   Do **not** add the in-app URL path — origins have no path. You do not need a client secret.
5. Paste the Client ID into VaultKeys:
   - New user: welcome screen → **Restore** tab → **From Google Drive**, or
   - Existing user: **Settings → Encrypted Google Drive backup → Google OAuth Client ID → Save Client ID**.
6. Choose **Connect Google Drive**, approve access in the Google window, then **Back up now**.

The Client ID is not a secret; it only identifies your Google Cloud project. It is stored in this browser's preferences.

### How backup and sync behave

- **Manual backup**: *Back up now* in Settings, or **Restore from Drive** to replace the vault on this device with the Drive copy.
- **Auto-backup** (on by default): about 1.8 seconds after a change, while the vault is unlocked and Drive is connected. It runs silently.
- **Conflict protection**: before overwriting a Drive backup that differs from what this device last uploaded, VaultKeys compares the remote file's modified time with its remembered baseline.
  - If the remote file changed elsewhere, auto-backup **stops and shows a conflict banner** — it never silently overwrites the other device's copy.
  - Choose **Review conflict** to either **restore the Drive backup** (replacing local data after confirming your password) or **overwrite Drive with this device** (with an explicit confirmation).
  - Restoring from Drive sets the baseline to the restored copy. Restoring from a file resets the baseline, so the next Drive backup will ask before overwriting.
- **Session expiry / offline / errors**: if Google rejects the session or the network fails, auto-backup pauses and a banner explains what happened — with a **Reconnect** or **Retry** button. No upload is attempted again until you act.
- **No auto-connect**: unlocking or reloading never connects to Google by itself. After a reload you must reconnect (Google sign-in is required again because the token only lived in memory).
- **Disconnect** revokes the token, forgets the in-memory session, and stops auto-backup. It keeps the sync baseline so conflict detection still works if you reconnect. It does **not** delete the Drive file: the hidden app data folder is not shown in the normal Drive interface, so to remove the backup itself, revoke VaultKeys' access for your Google account (Google Account → Security → Third-party apps) and, if you want the ciphertext gone, delete the app's data via the Drive API (`files.delete` on the file id in the app data folder).

### Using VaultKeys on multiple devices

1. **Device A**: create the vault, add items, connect Drive, **Back up now**.
2. **Device B**: open the app, go to the welcome screen's **Restore** tab → **From Google Drive**, enter the same Client ID, connect, and enter **the master password the backup was made with**. The restored vault replaces nothing on Device B if it has no local vault (if it does, the restore flow warns that it will be replaced).
3. Continue working on one device at a time; changes auto-backup while unlocked and connected. If both devices changed since the last sync, the conflict banner protects both copies and you choose which side wins.

**There is no merge.** Sync is explicitly last-writer-wins *with your consent* when the remote copy differs. If the same item was edited on two devices without syncing in between, restoring one backup replaces the other device's changes on that device.

A new vault starts disconnected even if you signed in to Drive from the welcome screen; each vault keeps its own sync baseline.

---

## Security model

### Cryptography

| Purpose | Primitive |
| --- | --- |
| Key derivation from master password | **Argon2id** via vendored `hash-wasm` 4.12.0 (WASM): 64 MiB memory, 3 iterations, parallelism 1, 32-byte output, random 16-byte salt per wrap |
| Key wrapping | A random 32-byte **vault key** is encrypted with the derived key using **AES-256-GCM**, random 96-bit IV, AAD `ciphernest:key-wrap:v1` |
| Vault payload | JSON vault data encrypted with the vault key using **AES-256-GCM**, fresh random 96-bit IV per save, AAD `ciphernest:vault:v1` |
| Randomness | `crypto.getRandomValues` / `crypto.subtle` from the browser |

Changing the master password derives a new key from the new password with a new salt and re-wraps the same random vault key; the payload ciphertext is untouched.

### Backup envelope format

```json
{
  "format": "ciphernest-vault",
  "version": 1,
  "updatedAt": "2026-01-01T00:00:00.000Z",
  "kdf": {
    "algorithm": "argon2id",
    "salt": "base64",
    "memorySize": 65536,
    "iterations": 3,
    "parallelism": 1,
    "hashLength": 32
  },
  "wrappedKey": { "iv": "base64", "ciphertext": "base64" },
  "payload": { "iv": "base64", "ciphertext": "base64" }
}
```

- `updatedAt` at the top level is a monotonic **sync revision** (strictly increasing per change), not a wall-clock timestamp.
- On restore, the app validates the envelope structure and KDF parameter bounds before asking for the backup password.
- Newer format versions are rejected with a clear message rather than guessed at.
- **Compatibility:** the envelope format id (`ciphernest-vault`), AAD strings (`ciphernest:key-wrap:v1`, `ciphernest:vault:v1`), `localStorage` keys (`ciphernest.envelope.v1`, `ciphernest.prefs.v1`), Drive backup filename (`ciphernest-backup.json`), and backup file extension are kept from the earlier CipherNest branding so existing vaults, exports, and Drive backups continue to open without migration. Only user-visible branding changed to VaultKeys. Login items saved without a `service` field get one inferred on load (from the old name, website hostname, or "Other").

### What is stored where

| Location | Contents |
| --- | --- |
| `localStorage['ciphernest.envelope.v1']` | The encrypted envelope (ciphertext + KDF metadata) |
| `localStorage['ciphernest.prefs.v1']` | Auto-lock and clipboard settings, Drive Client ID, auto-backup toggle, Drive file id, sync baseline timestamps |
| Memory only | Master password while submitting, derived key / vault key, decrypted vault data (while unlocked), Google access token, revealed secrets |
| Google Drive `appDataFolder` | `ciphernest-backup.json` — the encrypted envelope |
| Exported `.svault` file | The encrypted envelope |

The vault is saved with a write queue so overlapping edits cannot clobber each other; if saving fails (for example storage is full or blocked), VaultKeys tells you instead of silently continuing.

### What VaultKeys does **not** protect against

No browser-based vault can defend against a compromised device or a compromised page. Be aware of these limits:

- **A forgotten master password cannot be recovered.** There is no backdoor, no recovery code, no server-side reset. Write your master password down somewhere safe offline, or store it in a reputable offline password manager.
- **Anyone with your unlocked vault has your secrets.** Auto-lock limits the window, but a malicious person (or malware) using your unlocked browser session can read items, export the vault, or copy secrets.
- **Compromised device or browser.** Keyloggers, screen capture, malicious browser extensions, other scripts running on the same origin, and a tampered copy of the app files can capture your master password or decrypted data. Serving the app over HTTPS from a trustworthy host and keeping your browser and extensions clean matters.
- **Clipboard is shared.** Other apps and clipboard managers can read what you copy; auto-clear is best effort and cannot erase clipboard history kept by the OS or third-party tools.
- **Metadata is not encrypted.** The envelope reveals: that it is a VaultKeys vault, format version, KDF parameters, creation/update timestamps, and the approximate size of your vault (which hints at item count and note lengths). Google also sees the backup file's name, size, and modification times, and sees that your account uses this OAuth app.
- **Google Drive is still Google.** Backups are end-to-end encrypted against Google *if* your master password stays strong and secret; Google can withhold, delete, rate-limit, or serve back an older copy of the file, and can see access patterns. A malicious Google (or someone with your Google account) could delete the backup or substitute an older encrypted backup; VaultKeys will detect a changed `modifiedTime` against its local baseline and ask before overwriting, and cannot decrypt anything.
- **Older backups stay decryptable with older passwords.** Changing the master password does not retroactively invalidate exported files or Drive copies made before the change (Drive copies get overwritten on the next backup). Delete old exports you no longer need.
- **No secure erase on flash/SSD.** Locking wipes keys from JavaScript memory as best as the runtime allows; browsers and the OS may still hold copies in memory, swap, or crash dumps.
- **Last-write-wins sync.** There is no merge of concurrent edits (see above).
- **Service-worker cache.** The offline cache holds the app's HTML/CSS/JS only — never your vault data or plaintext. A stale cached copy of the app is refreshed in the background; reload after updates.
- **Supply chain.** The only third-party code includes the vendored `hash-wasm` Argon2 build (license in `vendor/`) and Google's Identity Services script loaded directly from `accounts.google.com` only when you use Drive. The Content Security Policy in `index.html` restricts scripts to the app's own origin, `'wasm-unsafe-eval'` (needed for the WASM Argon2), and Google's GIS script.
- **Not independently audited.** Review the code, or have someone qualified do so, before trusting it with high-value secrets. Keep an independent backup of anything critical.

---

## Testing

Unit tests cover the crypto, vault (including service grouping, migration, and legacy authenticator skipping), strength scoring, and Drive client modules, including tamper detection, envelope validation, and password-change re-wrapping:

```bash
node --test tests/unit.test.mjs
```

(On Windows without Node on `PATH`, use any Node 20+ binary, e.g. `node.exe --test tests\unit.test.mjs`.) The suite has 14 tests and runs in about 5 seconds, mostly spent on Argon2id key derivation in the crypto tests.

Browser end-to-end tests live in `tests/e2e/` and use Playwright to drive the real app in headless Microsoft Edge (or any Chromium browser via `EDGE_PATH`). Start `python scripts/serve.py --no-browser` first, then run them one at a time:

```bash
pip install -r tests/e2e/requirements.txt   # Python package only; drives your installed browser
python tests/e2e/pwa_offline_e2e.py         # manifest, icons, service worker, cache contents, offline reload + unlock + edit
python tests/e2e/clipboard_layout_e2e.py    # service pages, real copy buttons, clipboard auto-clear timer, lock clearing, 390px/360px layouts
python tests/e2e/drive_backup_e2e.py        # Drive connect/backup/auto-backup/conflict/restore/errors/reload/disconnect
```

`drive_backup_e2e.py` mocks Google Identity Services and the Drive API inside the browser, so it needs no Google account and never contacts Google. It exercises the same requests the app sends for real (bearer token, `spaces=appDataFolder` listing, media upload, revoke). See `tests/e2e/README.md` for details.

**Not tested against live Google servers** in this environment: a real end-to-end Drive run requires your own Google Cloud project, OAuth Client ID, and Google account. Real-world consent screens, pop-up blockers, and API quota behavior may still differ from the mock.

---

## Project layout

```
index.html                 App shell, CSP, boot screen
manifest.webmanifest       PWA manifest
sw.js                      Service worker (offline app shell; never caches Google APIs)
start.bat / start.sh       One-step local launchers
scripts/serve.py           Python static server (localhost, correct MIME types, security headers)
css/styles.css             Complete design system (dark theme, responsive)
js/app.js                  UI, state, event handling, Drive sync orchestration
js/crypto.js               Envelope validation, Argon2id KDF, AES-GCM key wrap + payload
js/vault.js                Item schema, service grouping, validation, CRUD, search, favorites, sorting, sanitising
js/generator.js            Password strength scoring and master-password validation (generator removed)
js/words.js                Word list used to score passphrase-style master passwords
js/drive.js                Google Identity Services loader, Drive app-data REST client
js/store.js                localStorage persistence for envelope + non-secret prefs
js/icons.js                Inline SVG icon set
vendor/argon2.umd.min.js   hash-wasm 4.12.0 Argon2 (WASM), MIT-licensed
vendor/LICENSE-hash-wasm.txt
assets/icons/              PWA icons (SVG, 192/512 PNG, maskable, apple-touch)
tests/unit.test.mjs        Node built-in test runner unit tests (crypto, vault, strength scoring, Drive client)
tests/e2e/                 Optional Playwright browser checks (clipboard/layout, PWA offline, mocked Drive backup)
README.md                  This file
.gitignore                 Ignores caches, logs, test screenshots, and vault exports
```

No files are generated at runtime; the repository root is the deployable site.

---

## Limitations and tips

- **Keep a backup.** Clearing your browser's site data / storage deletes the device-local vault. Use **Export encrypted backup** regularly and store the file somewhere safe. The export is still encrypted with your master password.
- **Master password choice matters.** VaultKeys requires at least 12 characters and rejects weak or common passwords. Prefer a long, unique passphrase you can remember — a word list based passphrase of 5–6 random words plus a number works well; the strength meter gives live feedback as you type.
- **Master password and backups:** if you change your master password, make a fresh Drive and/or file backup, because old backups still require the old password.
- **Drive backup slot:** there is one shared `ciphernest-backup.json` per Google account. Two people sharing a Drive account (or two unrelated vaults using the same Google account) would overwrite each other's slot — use separate Google accounts or file backups instead.
- **No trash / version history.** Deleting an item or removing an account removes it from the current vault; an existing older backup or export is the only way to recover it.
- **Service names:** accounts are grouped by the service text you type, ignoring case and extra spaces. Renaming a login's service moves it to that service's page.
- **Browsers:** needs Web Crypto and WASM (all current browsers). Private/incognito windows may wipe the local vault when closed.
- **Google Cloud project status:** if you set the OAuth consent screen publishing status to *Testing*, only listed test users can sign in; tokens are short-lived, which is fine here. No verification review is needed for personal use with your own account.

---

## License / third-party notices

VaultKeys' own code is provided as-is for personal use. The bundled `vendor/argon2.umd.min.js` is from [hash-wasm](https://github.com/Daninet/hash-wasm) (MIT) — see `vendor/LICENSE-hash-wasm.txt`. Google Identity Services is loaded from Google at runtime and is subject to Google's terms; Google Drive is a trademark of Google LLC.
