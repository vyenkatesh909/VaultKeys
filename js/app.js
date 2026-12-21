/**
 * VaultKeys — application shell, vault UI, and Google Drive orchestration.
 *
 * Security invariants:
 *  - The master password, derived AES keys, and Google access tokens only live
 *    in memory while this tab is open and unlocked.
 *  - Only the encrypted envelope is written to localStorage, exported, or sent
 *    to Google Drive.
 *  - Plaintext vault data lives in memory only while unlocked and is dropped
 *    on lock, reload, or tab close.
 */
import {
  createVaultEnvelope,
  unlockEnvelope,
  validateEnvelope,
  unwrapVaultKey,
  rewrapEnvelope,
  encryptVaultPayload,
  withPayload,
  wipeBytes,
} from './crypto.js';
import {
  ITEM_TYPES,
  TYPE_ORDER,
  FIELD_SCHEMAS,
  createVaultData,
  defaultFields,
  detailFields,
  getField,
  addItem,
  updateItem,
  deleteItem,
  toggleFavorite,
  findItem,
  sanitizeVaultData,
  selectItems,
  countItems,
  maskSecret,
  itemSubtitle,
  itemAccessibleSummary,
  itemTitle,
  groupLoginsByService,
  serviceKey,
  DEFAULT_SERVICE,
  hostnameFromUrl,
  nextIsoTimestamp,
  VaultValidationError,
} from './vault.js';
import {
  scorePassword,
  validateMasterPassword,
  MASTER_PASSWORD_MIN_LENGTH,
} from './generator.js';
import {
  AUTO_LOCK_OPTIONS,
  CLIPBOARD_OPTIONS,
  loadPrefs,
  savePrefs,
  loadStoredEnvelope,
  saveStoredEnvelope,
  storageAvailable,
} from './store.js';
import {
  GoogleDriveBackup,
  DriveError,
  loadGoogleIdentity,
  BACKUP_FILENAME,
} from './drive.js';
import { icon, logoMark } from './icons.js';

/* ==========================================================================
   Constants, helpers, and app state
   ========================================================================== */

const bootScreen = document.getElementById('boot-screen');
const authRoot = document.getElementById('auth-root');
const vaultRoot = document.getElementById('vault-root');
const modalRoot = document.getElementById('modal-root');
const confirmRoot = document.getElementById('confirm-root');
const toastRoot = document.getElementById('toast-root');
const fileInput = document.getElementById('backup-file-input');

const ITEM_VIEWS = Object.freeze(['all', 'favorites', 'login', 'bank', 'note']);
const ALL_VIEWS = Object.freeze([...ITEM_VIEWS, 'settings']);
const MAX_BACKUP_FILE_BYTES = 25 * 1024 * 1024;
const AUTO_BACKUP_DELAY = 1800;

const TYPE_TINT = Object.freeze({
  login: 'tint-login',
  bank: 'tint-bank',
  note: 'tint-note',
});

const VIEW_HEADINGS = Object.freeze({
  all: {
    title: 'Your vault',
    desc: 'Everything you save is encrypted on this device with your master password. No account, no cloud required.',
  },
  favorites: {
    title: 'Favorites',
    desc: 'The items you reach for most, kept close at hand.',
  },
  login: {
    title: 'Logins',
    desc: 'Accounts grouped by service or app. Open a service to see its email IDs and add or remove accounts.',
  },
  bank: {
    title: 'Bank accounts',
    desc: 'Account numbers, IFSC or routing codes, net-banking details, and linked contacts.',
  },
  note: {
    title: 'Secure notes',
    desc: 'Private text, recovery codes, and anything else you want encrypted at rest.',
  },
  settings: {
    title: 'Settings',
    desc: 'Control how VaultKeys locks, copies, and backs up your encrypted vault.',
  },
});

const state = {
  screen: 'boot', // boot | welcome | unlock | vault
  authTab: 'create', // create | restore | unlock
  localCorrupt: false,
  unlockReason: '',
  pendingAuthError: '',
  vaultKey: null,
  data: null,
  envelope: null,
  session: 0,
  prefs: loadPrefs(),
  view: 'all',
  service: null, // key of the open service page inside the Logins view
  search: '',
  sort: 'recent',
  storageError: null,
  modal: null,
  pendingRestore: null,
  drive: {
    backup: null,
    busy: false,
    lastError: null,
    conflict: null,
    lastBackupAt: '',
  },
};

const ESC_MAP = Object.freeze({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' });
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ESC_MAP[ch]);
}

const DATE_FMT = new Intl.DateTimeFormat(undefined, { day: 'numeric', month: 'short', year: 'numeric' });
const DATETIME_FMT = new Intl.DateTimeFormat(undefined, {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: 'numeric',
  minute: '2-digit',
});

function toDate(value) {
  const time = typeof value === 'number' ? value : Date.parse(value || '');
  return Number.isNaN(time) ? null : new Date(time);
}

function formatDate(value) {
  const date = toDate(value);
  return date ? DATE_FMT.format(date) : '—';
}

function formatDateTime(value) {
  const date = toDate(value);
  return date ? DATETIME_FMT.format(date) : '—';
}

function formatRelative(value) {
  const date = toDate(value);
  if (!date) return '—';
  const seconds = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
  if (seconds < 45) return 'just now';
  const minutes = Math.round(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days < 7) return `${days}d ago`;
  return formatDate(value);
}

function plural(count, singular, pluralForm) {
  return `${count} ${count === 1 ? singular : pluralForm || `${singular}s`}`;
}

function cloneData(data) {
  return JSON.parse(JSON.stringify(data));
}

function focusEl(selector, root = document) {
  const target = root.querySelector(selector);
  if (target && typeof target.focus === 'function') target.focus({ preventScroll: false });
  return target;
}

/* ==========================================================================
   Toasts
   ========================================================================== */

function toast(message, type = 'success') {
  if (!toastRoot) return;
  const iconName = type === 'error' ? 'alert-triangle' : type === 'info' ? 'info' : 'check';
  const node = document.createElement('div');
  node.className = `toast ${type}`;
  node.setAttribute('role', type === 'error' ? 'alert' : 'status');
  node.innerHTML = `${icon(iconName, 18)}<span>${esc(message)}</span>`;
  while (toastRoot.children.length >= 4) toastRoot.firstElementChild.remove();
  toastRoot.appendChild(node);
  const lifetime = type === 'error' ? 6500 : 4200;
  window.setTimeout(() => {
    node.classList.add('is-leaving');
    window.setTimeout(() => node.remove(), 240);
  }, lifetime);
}

/* ==========================================================================
   Clipboard with best-effort auto-clear
   ========================================================================== */

let clipboardTimer = null;
let clipboardArmed = false;

function fallbackCopy(text) {
  try {
    const area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0;';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    area.remove();
    return ok;
  } catch {
    return false;
  }
}

async function copyText(text, { sensitive = false, label = 'Copied' } = {}) {
  const value = typeof text === 'string' ? text : '';
  if (!value) {
    toast('Nothing to copy.', 'info');
    return false;
  }
  let copied = false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      copied = true;
    }
  } catch {
    copied = false;
  }
  if (!copied) copied = fallbackCopy(value);
  if (!copied) {
    toast('Could not copy automatically. Reveal the value and copy it manually.', 'error');
    return false;
  }
  if (!sensitive) {
    toast(label, 'success');
    return true;
  }
  const seconds = state.prefs.clipboardClearSeconds;
  clearTimeout(clipboardTimer);
  clipboardTimer = null;
  clipboardArmed = false;
  if (seconds > 0) {
    clipboardArmed = true;
    toast(`${label}. Clipboard clears in ${seconds}s.`, 'success');
    clipboardTimer = window.setTimeout(() => {
      clipboardTimer = null;
      clipboardArmed = false;
      try {
        navigator.clipboard?.writeText('')?.catch(() => {});
      } catch {
        // Best effort only.
      }
    }, seconds * 1000);
  } else {
    toast(label, 'success');
  }
  return true;
}

function clearSensitiveClipboard() {
  const wasArmed = clipboardArmed || clipboardTimer !== null;
  clearTimeout(clipboardTimer);
  clipboardTimer = null;
  clipboardArmed = false;
  if (wasArmed) {
    try {
      navigator.clipboard?.writeText('')?.catch(() => {});
    } catch {
      // Best effort only.
    }
  }
}

/* ==========================================================================
   Auth screen rendering
   ========================================================================== */

function authHeroHtml(mode) {
  const title =
    mode === 'unlock'
      ? 'Welcome back. Your vault stayed <em>sealed</em>.'
      : 'Your secrets, <em>sealed</em> on your device.';
  const copy =
    mode === 'unlock'
      ? 'VaultKeys keeps only ciphertext in this browser. Enter your master password to decrypt the vault into this tab’s memory.'
      : 'VaultKeys encrypts passwords, bank details, and notes before they touch storage. No account. No recovery backdoor. No one else holding the key.';
  return `
    <aside class="auth-hero" aria-label="About VaultKeys">
      <div>
        <a class="brand" href="./" aria-label="VaultKeys home">
          ${logoMark(36)}
          <span>VaultKeys</span>
        </a>
      </div>
      <div class="hero-content">
        <p class="eyebrow">Private by design</p>
        <h1 class="hero-title">${title}</h1>
        <p class="hero-copy">${copy}</p>
        <ul class="hero-points">
          <li>
            <span class="point-icon">${icon('shield-lock', 18)}</span>
            <span><strong>Only your master password unlocks it.</strong> Argon2id hardens the key; AES-256-GCM seals every item.</span>
          </li>
          <li>
            <span class="point-icon">${icon('cloud', 18)}</span>
            <span><strong>Encrypted Google Drive backup.</strong> Only ciphertext ever reaches your private app folder—Google can’t read it.</span>
          </li>
          <li>
            <span class="point-icon">${icon('smartphone', 18)}</span>
            <span><strong>Local-first and installable.</strong> Works offline on this device; move between devices with encrypted backup and restore.</span>
          </li>
        </ul>
      </div>
      <p class="hero-foot">${icon('lock', 15)}<span>Your master password never leaves this device.</span></p>
    </aside>`;
}

function updateCreateStrengthDom(form) {
  if (!form) return;
  const pwInput = form.querySelector('#create-password');
  const confirmInput = form.querySelector('#create-confirm');
  const meter = form.querySelector('#create-strength');
  if (!pwInput || !meter) return;
  const pw = pwInput.value;
  const confirm = confirmInput ? confirmInput.value : '';
  const info = pw ? scorePassword(pw) : null;
  meter.dataset.score = info ? String(info.score) : '0';
  const label = meter.querySelector('[data-strength-label]');
  const bits = meter.querySelector('[data-strength-bits]');
  const feedback = meter.querySelector('[data-strength-feedback]');
  if (label) label.textContent = info ? info.label : 'Enter a master password';
  if (bits) bits.textContent = info ? `≈ ${info.bits} bits` : '';
  if (feedback) {
    feedback.textContent = info
      ? info.feedback
      : 'Aim for a long, unique passphrase or a random mix of characters.';
  }
  const rules = [
    ['length', pw.length >= MASTER_PASSWORD_MIN_LENGTH],
    ['strength', Boolean(pw) && info.score >= 2],
    ['match', Boolean(pw) && pw === confirm],
  ];
  for (const [rule, done] of rules) {
    form.querySelector(`[data-rule="${rule}"]`)?.classList.toggle('is-done', done);
  }
}

function createVaultCardHtml() {
  const corrupt = state.localCorrupt
    ? `<div class="callout danger" style="margin-bottom: 1rem">${icon('alert-triangle', 17)}<span><strong>The vault saved in this browser is unreadable.</strong> Creating a new vault will replace it. If you have an encrypted backup, restore it instead.</span></div>`
    : '';
  return `
    <div class="auth-card-head">
      <div class="auth-icon">${icon('shield-lock', 22)}</div>
      <h2>Create your private vault</h2>
      <p>Choose a master password. It encrypts everything you save and is never sent anywhere.</p>
    </div>
    ${corrupt}
    <form class="auth-form" id="create-form" data-form="create-vault" novalidate>
      <div class="field">
        <label for="create-password">Master password</label>
        <div class="input-group">
          <input class="input" id="create-password" name="password" type="password" autocomplete="new-password" placeholder="At least ${MASTER_PASSWORD_MIN_LENGTH} characters" spellcheck="false" required />
          <div class="input-actions">
            <button type="button" class="icon-btn" data-action="toggle-password" data-target="create-password" aria-label="Show password" title="Show password">${icon('eye', 18)}</button>
          </div>
        </div>
      </div>
      <div class="strength" id="create-strength" data-score="0" aria-live="polite">
        <div class="strength-bars" aria-hidden="true"><span></span><span></span><span></span><span></span></div>
        <div class="strength-meta">
          <span class="strength-label" data-strength-label>Enter a master password</span>
          <span data-strength-bits></span>
        </div>
        <p class="strength-feedback" data-strength-feedback>Aim for a long, unique passphrase or a random mix of characters.</p>
      </div>
      <ul class="rules" aria-label="Master password requirements">
        <li class="rule" data-rule="length"><span class="rule-mark">${icon('check', 11)}</span>At least ${MASTER_PASSWORD_MIN_LENGTH} characters</li>
        <li class="rule" data-rule="strength"><span class="rule-mark">${icon('check', 11)}</span>Rated Fair or stronger (a long passphrase works well)</li>
        <li class="rule" data-rule="match"><span class="rule-mark">${icon('check', 11)}</span>Both passwords match</li>
      </ul>
      <div class="field">
        <label for="create-confirm">Confirm master password</label>
        <div class="input-group">
          <input class="input" id="create-confirm" name="confirm" type="password" autocomplete="new-password" placeholder="Type it again" spellcheck="false" required />
          <div class="input-actions">
            <button type="button" class="icon-btn" data-action="toggle-password" data-target="create-confirm" aria-label="Show confirmation" title="Show confirmation">${icon('eye', 18)}</button>
          </div>
        </div>
      </div>
      <label class="check-row" for="create-ack">
        <input type="checkbox" id="create-ack" name="ack" />
        <span>I understand that if I forget my master password, my vault and backups cannot be recovered—by VaultKeys or anyone else.</span>
      </label>
      <div class="auth-error" id="create-error" role="alert" hidden></div>
      <button class="btn btn-primary btn-lg btn-block" type="submit">${icon('shield-check', 18)}<span>Create encrypted vault</span></button>
    </form>`;
}

function unlockCardHtml(reason) {
  const reasonText =
    reason === 'inactivity'
      ? 'Locked after a period of inactivity. Enter your master password to continue.'
      : reason === 'manual'
        ? 'Vault locked. Enter your master password to continue.'
        : '';
  return `
    <div class="auth-card-head">
      <div class="auth-icon">${icon('lock', 22)}</div>
      <h2>Unlock your vault</h2>
      <p>Enter your master password to decrypt the vault stored in this browser.</p>
    </div>
    ${
      reasonText
        ? `<div class="callout" style="margin-bottom: 1rem">${icon(reason === 'inactivity' ? 'clock' : 'lock', 17)}<span>${esc(reasonText)}</span></div>`
        : ''
    }
    <form class="auth-form" id="unlock-form" data-form="unlock-vault" novalidate>
      <div class="field">
        <label for="unlock-password">Master password</label>
        <div class="input-group">
          <input class="input" id="unlock-password" name="password" type="password" autocomplete="current-password" placeholder="Your master password" spellcheck="false" required />
          <div class="input-actions">
            <button type="button" class="icon-btn" data-action="toggle-password" data-target="unlock-password" aria-label="Show password" title="Show password">${icon('eye', 18)}</button>
          </div>
        </div>
      </div>
      <div class="auth-error" id="unlock-error" role="alert" hidden></div>
      <button class="btn btn-primary btn-lg btn-block" type="submit">${icon('lock', 18)}<span>Unlock vault</span></button>
    </form>
    <p class="auth-switch">Need to restore a backup? <button type="button" class="text-link" data-action="auth-show-restore">Restore instead</button></p>`;
}

function restoreCardHtml() {
  const hasLocal = Boolean(state.envelope);
  const errorText = state.pendingAuthError || '';
  const title = hasLocal ? 'Restore a backup' : 'Restore your vault';
  const intro = hasLocal
    ? 'Decrypt a backup and replace the vault currently saved in this browser.'
    : 'Already have an encrypted backup? Restore it with the master password that protected it.';
  return `
    <div class="auth-card-head">
      <div class="auth-icon">${icon('file-up', 22)}</div>
      <h2>${title}</h2>
      <p>${intro}</p>
    </div>
    ${
      hasLocal
        ? `<div class="callout warn" style="margin-bottom: 1rem">${icon('alert-triangle', 17)}<span><strong>Restoring replaces this browser’s vault.</strong> Make sure you have the backup’s master password before you continue.</span></div>`
        : ''
    }
    ${
      state.localCorrupt
        ? `<div class="callout danger" style="margin-bottom: 1rem">${icon('alert-triangle', 17)}<span>The local vault is unreadable. Restoring a backup will replace it.</span></div>`
        : ''
    }
    <div class="auth-error" id="restore-error" role="alert" ${errorText ? '' : 'hidden'}>${errorText ? `${icon('alert-triangle', 16)}<span>${esc(errorText)}</span>` : ''}</div>
    <div class="restore-options">
      <div class="restore-block">
        <p class="restore-block-title">${icon('file-down', 18)}<span>From a backup file</span></p>
        <p>Select a <span class="inline-code">.svault</span> or <span class="inline-code">.json</span> backup exported from VaultKeys.</p>
        <button type="button" class="btn btn-secondary btn-block" data-action="pick-backup-file">${icon('file-up', 17)}<span>Choose backup file</span></button>
      </div>
      <div class="restore-divider">or</div>
      <div class="restore-block">
        <p class="restore-block-title">${icon('cloud', 18)}<span>From Google Drive</span></p>
        <p>Connect with your own Google OAuth Client ID, then find the encrypted <span class="inline-code">${BACKUP_FILENAME}</span> file in VaultKeys’s private app folder.</p>
        <div class="field">
          <label for="auth-drive-client">Google OAuth Client ID</label>
          <input class="input" id="auth-drive-client" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="1234…apps.googleusercontent.com" value="${esc(state.prefs.drive.clientId)}" />
          <p class="field-hint">Setup instructions are in Settings after you create a vault. Allow pop-ups for Google sign-in.</p>
        </div>
        <button type="button" class="btn btn-primary btn-block" data-action="auth-drive-restore">${icon('cloud', 17)}<span>Connect &amp; find backup</span></button>
      </div>
    </div>`;
}

function renderAuth() {
  if (!authRoot) return;
  const mode =
    state.screen === 'unlock' && state.authTab !== 'restore'
      ? 'unlock'
      : state.authTab === 'restore'
        ? 'restore'
        : 'create';
  const showTabs = state.screen === 'welcome';
  const tabs = showTabs
    ? `<div class="auth-tabs" role="tablist" aria-label="Vault setup">
        <button type="button" class="auth-tab ${mode === 'create' ? 'is-active' : ''}" role="tab" aria-selected="${mode === 'create'}" data-action="auth-tab" data-tab="create">Create vault</button>
        <button type="button" class="auth-tab ${mode === 'restore' ? 'is-active' : ''}" role="tab" aria-selected="${mode === 'restore'}" data-action="auth-tab" data-tab="restore">Restore backup</button>
      </div>`
    : '';
  let card = '';
  if (mode === 'unlock') card = unlockCardHtml(state.unlockReason);
  else if (mode === 'create') card = createVaultCardHtml();
  else card = restoreCardHtml();

  const backToUnlock =
    mode === 'restore' && state.screen === 'unlock'
      ? `<p class="auth-switch"><button type="button" class="text-link" data-action="auth-show-unlock">${icon('arrow-left', 15)}<span>Back to unlock</span></button></p>`
      : '';

  authRoot.innerHTML = `
    <div class="auth-layout">
      ${authHeroHtml(mode === 'unlock' ? 'unlock' : 'welcome')}
      <main class="auth-panel">
        <div class="auth-card">
          ${tabs}
          ${card}
          ${backToUnlock}
        </div>
        <p class="auth-legal">${icon('shield-check', 15)}<span>Encrypted on this device · No account · No recovery key</span></p>
      </main>
    </div>`;
  document.body.dataset.screen = mode === 'unlock' ? 'unlock' : 'welcome';
  authRoot.hidden = false;
  if (mode === 'unlock') queueMicrotask(() => focusEl('#unlock-password'));
}

function showAuthError(slotId, message) {
  const slot = document.getElementById(slotId);
  if (!slot) {
    toast(message, 'error');
    return;
  }
  slot.innerHTML = `${icon('alert-triangle', 16)}<span>${esc(message)}</span>`;
  slot.hidden = false;
  const form = slot.closest('form');
  if (form) {
    form.classList.remove('shake');
    void form.offsetWidth;
    form.classList.add('shake');
  }
}

function clearAuthError(slotId) {
  const slot = document.getElementById(slotId);
  if (!slot) return;
  slot.hidden = true;
  slot.innerHTML = '';
}

function showRestoreError(message) {
  if (state.screen === 'vault') {
    toast(message, 'error');
    return;
  }
  state.authTab = 'restore';
  state.pendingAuthError = message;
  renderAuth();
}

function renderFatal(title, intro, tips) {
  if (bootScreen) bootScreen.hidden = true;
  document.body.dataset.screen = 'fatal';
  if (vaultRoot) {
    vaultRoot.hidden = true;
    vaultRoot.innerHTML = '';
  }
  if (authRoot) {
    authRoot.hidden = false;
    authRoot.innerHTML = `
      <main class="fatal-card" role="alert">
        <div class="fatal-icon">${icon('alert-triangle', 26)}</div>
        <h1>${esc(title)}</h1>
        <p>${esc(intro)}</p>
        <ul>${tips.map((tip) => `<li>${tip}</li>`).join('')}</ul>
      </main>`;
  }
}

function renderApp() {
  if (bootScreen) bootScreen.hidden = true;
  document.body.classList.remove('modal-open');
  if (state.screen === 'vault' && state.vaultKey && state.data) {
    document.body.dataset.screen = 'vault';
    authRoot.hidden = true;
    authRoot.innerHTML = '';
    vaultRoot.hidden = false;
    renderVaultShell();
    renderView();
    refreshDriveUi();
  } else {
    document.body.dataset.screen = state.screen === 'unlock' ? 'unlock' : 'welcome';
    vaultRoot.hidden = true;
    vaultRoot.innerHTML = '';
    authRoot.hidden = false;
    renderAuth();
  }
}

/* ==========================================================================
   Serialized local persistence
   ========================================================================== */

let persistChain = Promise.resolve();

function persistData() {
  const session = state.session;
  if (!state.vaultKey || !state.data || state.screen !== 'vault') {
    return Promise.resolve({ ok: false, stale: true });
  }
  const snapshot = cloneData(state.data);
  const task = persistChain
    .catch(() => {})
    .then(async () => {
      if (session !== state.session || !state.vaultKey || state.screen !== 'vault') {
        return { ok: false, stale: true };
      }
      try {
        const previous = state.envelope;
        const timestamp = nextIsoTimestamp(previous?.updatedAt, snapshot.updatedAt);
        const payload = await encryptVaultPayload(state.vaultKey, snapshot);
        if (session !== state.session || !state.vaultKey) return { ok: false, stale: true };
        const nextEnvelope = withPayload(previous, payload, timestamp);
        saveStoredEnvelope(nextEnvelope);
        state.envelope = nextEnvelope;
        state.storageError = null;
        return { ok: true, envelope: nextEnvelope };
      } catch (error) {
        return { ok: false, error };
      }
    });
  persistChain = task;
  task.then((result) => {
    if (session !== state.session || state.screen !== 'vault') return;
    if (result.ok) {
      refreshDriveUi();
      scheduleAutoBackup();
    } else if (!result.stale) {
      state.storageError =
        result.error?.message || 'Could not save your latest changes to this browser.';
      refreshDriveUi();
    }
  });
  return task;
}

async function retryPendingSave() {
  if (state.screen !== 'vault') return;
  const result = await persistData();
  if (result.ok) toast('Changes saved to this browser.', 'success');
  else if (!result.stale) toast(state.storageError || 'Could not save changes.', 'error');
}

/* ==========================================================================
   Vault shell and navigation
   ========================================================================== */

const NAV_ITEMS = Object.freeze([
  { view: 'all', label: 'All items', icon: 'shield-lock' },
  { view: 'favorites', label: 'Favorites', icon: 'star' },
  { view: 'login', label: 'Logins', icon: 'key' },
  { view: 'bank', label: 'Bank accounts', icon: 'bank' },
  { view: 'note', label: 'Secure notes', icon: 'note' },
]);

const TOOL_ITEMS = Object.freeze([
  { view: 'settings', label: 'Settings', icon: 'sliders' },
]);

function navLinkHtml(item, counts) {
  const active = state.view === item.view;
  const count = counts[item.view];
  return `
    <button type="button" class="nav-link ${active ? 'is-active' : ''}" data-action="go-view" data-view="${item.view}" ${active ? 'aria-current="page"' : ''}>
      <span class="nav-icon">${icon(item.icon, 19)}</span>
      <span>${esc(item.label)}</span>
      ${count !== undefined ? `<span class="nav-count" data-count="${item.view}">${count}</span>` : ''}
    </button>`;
}

function renderVaultShell() {
  const counts = countItems(state.data.items);
  const searchVisible = ITEM_VIEWS.includes(state.view);
  vaultRoot.innerHTML = `
    <aside class="sidebar" id="sidebar" aria-label="Vault navigation">
      <div class="sidebar-head">
        <div>
          <a class="brand" href="./" data-action="go-view" data-view="all" aria-label="VaultKeys home">
            ${logoMark(30)}
            <span>VaultKeys</span>
          </a>
          <span class="brand-sub">Private vault</span>
        </div>
        <button type="button" class="icon-btn sidebar-close" data-action="close-sidebar" aria-label="Close navigation">${icon('x', 20)}</button>
      </div>
      <nav class="nav-scroll" aria-label="Vault views">
        <p class="nav-section-label">Vault</p>
        ${NAV_ITEMS.map((item) => navLinkHtml(item, counts)).join('')}
        <p class="nav-section-label">Tools</p>
        ${TOOL_ITEMS.map((item) => navLinkHtml(item, counts)).join('')}
      </nav>
      <div class="sidebar-foot">
        <button type="button" class="drive-mini" data-action="open-drive-settings" data-drive-mini aria-label="Google Drive backup status and settings">
          ${driveMiniHtml()}
        </button>
        <button type="button" class="btn btn-ghost lock-btn" data-action="lock-vault">
          ${icon('lock', 17)}<span>Lock vault</span>
        </button>
      </div>
    </aside>
    <div class="sidebar-backdrop" data-action="close-sidebar" aria-hidden="true"></div>
    <div class="main-area">
      <header class="topbar">
        <button type="button" class="icon-btn mobile-only" data-action="open-sidebar" aria-label="Open navigation" aria-controls="sidebar" aria-expanded="false">${icon('menu', 22)}</button>
        <div class="search-box" data-search-box ${searchVisible ? '' : 'hidden'}>
          <span class="search-icon">${icon('search', 18)}</span>
          <input id="search-input" type="search" placeholder="Search your vault…" aria-label="Search vault items" autocomplete="off" spellcheck="false" value="${esc(state.search)}" />
          <span class="search-kbd" aria-hidden="true">/</span>
          <button type="button" class="icon-btn search-clear" data-action="clear-search" aria-label="Clear search" ${state.search ? '' : 'hidden'}>${icon('x', 16)}</button>
        </div>
        <button type="button" class="btn btn-primary new-item-btn" data-action="new-item">
          ${icon('plus', 18)}<span>New item</span>
        </button>
      </header>
      <div class="drive-banner-slot" data-drive-banner-slot></div>
      <main id="main-content" class="view-root" tabindex="-1"></main>
    </div>`;
}

function syncShell() {
  if (state.screen !== 'vault' || !vaultRoot.firstElementChild) return;
  const counts = countItems(state.data.items);
  for (const key of Object.keys(counts)) {
    const node = vaultRoot.querySelector(`[data-count="${key}"]`);
    if (node) node.textContent = String(counts[key]);
  }
  vaultRoot.querySelectorAll('.nav-link[data-view]').forEach((btn) => {
    const active = btn.dataset.view === state.view;
    btn.classList.toggle('is-active', active);
    if (active) btn.setAttribute('aria-current', 'page');
    else btn.removeAttribute('aria-current');
  });
  const searchVisible = ITEM_VIEWS.includes(state.view);
  const searchBox = vaultRoot.querySelector('[data-search-box]');
  if (searchBox) searchBox.hidden = !searchVisible;
  const searchInput = document.getElementById('search-input');
  if (searchInput && document.activeElement !== searchInput && searchInput.value !== state.search) {
    searchInput.value = state.search;
  }
  const clearBtn = vaultRoot.querySelector('.search-clear');
  if (clearBtn) clearBtn.hidden = !state.search;
}

function openSidebar() {
  const sidebar = document.getElementById('sidebar');
  const backdrop = vaultRoot.querySelector('.sidebar-backdrop');
  if (sidebar) sidebar.classList.add('is-open');
  if (backdrop) backdrop.classList.add('is-open');
  vaultRoot.querySelector('[data-action="open-sidebar"]')?.setAttribute('aria-expanded', 'true');
}

function closeSidebar() {
  const sidebar = document.getElementById('sidebar');
  const backdrop = vaultRoot.querySelector('.sidebar-backdrop');
  if (sidebar) sidebar.classList.remove('is-open');
  if (backdrop) backdrop.classList.remove('is-open');
  vaultRoot.querySelector('[data-action="open-sidebar"]')?.setAttribute('aria-expanded', 'false');
}

function setView(view, { focus = true } = {}) {
  if (!ALL_VIEWS.includes(view)) view = 'all';
  state.view = view;
  state.service = null;
  if (!ITEM_VIEWS.includes(view)) state.search = '';
  closeSidebar();
  renderView();
  if (focus) {
    window.scrollTo({ top: 0, behavior: 'auto' });
    document.getElementById('main-content')?.focus({ preventScroll: true });
  }
  if (view === 'settings') preloadGoogleIfConfigured();
}

function openService(key) {
  state.view = 'login';
  state.service = key || null;
  state.search = '';
  closeSidebar();
  renderView();
  window.scrollTo({ top: 0, behavior: 'auto' });
  document.getElementById('main-content')?.focus({ preventScroll: true });
}

function closeService() {
  state.service = null;
  renderView();
  window.scrollTo({ top: 0, behavior: 'auto' });
  document.getElementById('main-content')?.focus({ preventScroll: true });
}

function renderView() {
  if (state.screen !== 'vault') return;
  const root = document.getElementById('main-content');
  if (!root) return;
  if (state.view === 'settings') root.innerHTML = renderSettingsView();
  else root.innerHTML = renderItemsView();
  syncShell();
  refreshDriveUi();
  if (state.view === 'settings') preloadGoogleIfConfigured();
}

/* ==========================================================================
   Item list views
   ========================================================================== */

function emptyStateHtml({ iconName, title, text, actions = '' }) {
  return `
    <div class="empty-state">
      <div class="empty-art" aria-hidden="true">${icon(iconName, 32)}</div>
      <h2>${esc(title)}</h2>
      <p>${esc(text)}</p>
      <div class="empty-actions">${actions}</div>
    </div>`;
}

function renderStatsHtml(counts) {
  return `
    <div class="stat-row" aria-label="Vault overview">
      ${TYPE_ORDER.map((type) => {
        const meta = ITEM_TYPES[type];
        return `
          <button type="button" class="stat-card" data-action="go-view" data-view="${type}" aria-label="${esc(meta.plural)}: ${counts[type]}">
            <span class="stat-icon ${TYPE_TINT[type]}">${icon(meta.icon, 20)}</span>
            <span class="stat-copy">
              <span class="stat-num">${counts[type]}</span>
              <span class="stat-label">${esc(meta.plural)}</span>
            </span>
          </button>`;
      }).join('')}
    </div>`;
}

function itemCardHtml(item) {
  const meta = ITEM_TYPES[item.type];
  const title = itemTitle(item);
  const favLabel = item.favorite ? `Remove ${title} from favorites` : `Add ${title} to favorites`;
  return `
    <article class="item-card" data-type="${item.type}">
      <button type="button" class="item-card-main" data-action="open-item" data-id="${esc(item.id)}" aria-label="${esc(itemAccessibleSummary(item))}">
        <span class="item-icon ${TYPE_TINT[item.type]}">${icon(meta.icon, 20)}</span>
        <span class="item-info">
          <span class="item-name">${esc(title)}</span>
          <span class="item-sub">${esc(itemSubtitle(item))}</span>
        </span>
      </button>
      <button type="button" class="icon-btn star-btn star ${item.favorite ? 'is-fav' : ''}" data-action="toggle-fav" data-id="${esc(item.id)}" aria-pressed="${item.favorite}" aria-label="${esc(favLabel)}" title="${item.favorite ? 'Remove from favorites' : 'Add to favorites'}">
        ${icon('star', 18)}
      </button>
      <div class="item-card-foot">
        <span class="type-chip">${esc(meta.label)}</span>
        <span class="item-date" title="Last updated ${esc(formatDateTime(item.updatedAt))}">${esc(formatDate(item.updatedAt))}</span>
      </div>
    </article>`;
}

/* Service "pages" for the Logins view: an index of services, and one page
   per service listing only account email IDs, with add/remove controls. */

function serviceCardHtml(group) {
  const countLabel = plural(group.count, 'account');
  return `
    <article class="service-card">
      <button type="button" class="service-card-main" data-action="open-service" data-service="${esc(group.key)}" aria-label="Open ${esc(group.service)} — ${esc(countLabel)}">
        <span class="item-icon tint-login">${icon('key', 20)}</span>
        <span class="item-info">
          <span class="item-name">${esc(group.service)}</span>
          <span class="item-sub">${esc(countLabel)}</span>
        </span>
        <span class="service-chevron" aria-hidden="true">${icon('chevron-right', 18)}</span>
      </button>
    </article>`;
}

function accountRowHtml(item) {
  const tag = String(item.fields.tag ?? '').trim();
  const email = String(item.fields.username ?? '').trim() || item.name || '';
  const title = tag || email;
  const favLabel = item.favorite ? `Remove ${title} from favorites` : `Add ${title} to favorites`;
  const openLabel = tag && email ? `Open ${title} (${email}) — view password` : `Open ${title} — view password`;
  return `
    <div class="account-row" data-id="${esc(item.id)}">
      <button type="button" class="account-main" data-action="open-item" data-id="${esc(item.id)}" aria-label="${esc(openLabel)}">
        <span class="item-icon sm tint-login">${icon('user', 18)}</span>
        <span class="account-copy">
          <span class="account-label">${esc(title)}</span>
          ${tag && email ? `<span class="account-email">${esc(email)}</span>` : ''}
        </span>
      </button>
      <button type="button" class="icon-btn star-btn star ${item.favorite ? 'is-fav' : ''}" data-action="toggle-fav" data-id="${esc(item.id)}" aria-pressed="${item.favorite}" aria-label="${esc(favLabel)}" title="${item.favorite ? 'Remove from favorites' : 'Add to favorites'}">
        ${icon('star', 18)}
      </button>
      <button type="button" class="icon-btn account-remove" data-action="remove-account" data-id="${esc(item.id)}" aria-label="Remove ${esc(title)}" title="Remove account">
        ${icon('trash', 17)}
      </button>
    </div>`;
}

function sortSelectHtml(label = 'Sort items') {
  const sortOptions = [
    ['recent', 'Recently updated'],
    ['name', 'Name A–Z'],
    ['created', 'Recently added'],
  ];
  return `
    <div class="view-tools">
      <label class="view-tools-label" for="sort-select">Sort</label>
      <select id="sort-select" class="input input-compact" data-change="sort" aria-label="${esc(label)}">
        ${sortOptions.map(([value, optionLabel]) => `<option value="${value}" ${state.sort === value ? 'selected' : ''}>${optionLabel}</option>`).join('')}
      </select>
    </div>`;
}

function renderLoginsView({ query, hasQuery }) {
  const heading = VIEW_HEADINGS.login;
  if (hasQuery) {
    const selected = selectItems(state.data.items, { view: 'login', query: state.search, sort: state.sort });
    const groups = groupLoginsByService(selected, { sort: state.sort });
    let body = '';
    if (selected.length === 0) {
      body = emptyStateHtml({
        iconName: 'search',
        title: 'No matches found',
        text: `No logins match “${query}”. Try fewer or different words—search looks through service names, email IDs, websites, and notes.`,
        actions: `<button type="button" class="btn btn-secondary" data-action="clear-search">${icon('x', 16)}<span>Clear search</span></button>`,
      });
    } else {
      body = groups
        .map(
          (group) => `
        <section class="service-section" aria-label="${esc(group.service)}">
          <div class="list-head">
            <h2>${esc(group.service)}</h2>
            <span class="list-count">${esc(plural(group.count, 'account'))}</span>
          </div>
          <div class="account-list">${group.accounts.map(accountRowHtml).join('')}</div>
        </section>`,
        )
        .join('');
    }
    return `
      <div class="view-head">
        <div>
          <h1 class="view-title">Search results</h1>
          <p class="view-desc">${esc(plural(selected.length, 'account'))} in ${groups.length} service${groups.length === 1 ? '' : 's'} matching “${esc(query)}”.</p>
        </div>
      </div>
      ${body}`;
  }

  const groups = groupLoginsByService(state.data.items, { sort: state.sort });
  const activeGroup = state.service ? groups.find((group) => group.key === state.service) : null;
  if (state.service && !activeGroup) state.service = null;

  if (activeGroup) {
    const countLabel = plural(activeGroup.count, 'account');
    return `
      <div class="view-head">
        <div>
          <button type="button" class="text-link back-link" data-action="close-service">${icon('arrow-left', 16)}<span>All services</span></button>
          <h1 class="view-title">${esc(activeGroup.service)}</h1>
          <p class="view-desc">${esc(countLabel)} saved under this service. Select an account to view its password.</p>
        </div>
        <div class="view-tools">
          <button type="button" class="btn btn-primary" data-action="add-service-account" data-service="${esc(activeGroup.service)}">${icon('plus', 17)}<span>Add account</span></button>
        </div>
      </div>
      <div class="list-head">
        <h2>Accounts</h2>
        <span class="list-count">${esc(countLabel)}</span>
      </div>
      <div class="account-list">${activeGroup.accounts.map(accountRowHtml).join('')}</div>`;
  }

  const totalAccounts = groups.reduce((sum, group) => sum + group.count, 0);
  let body = '';
  if (groups.length === 0) {
    body = emptyStateHtml({
      iconName: 'key',
      title: 'No logins yet',
      text: 'Create a service page like Gmail, Instagram, or Claude, then add its accounts. Only email IDs are listed on the page—passwords stay hidden until you open an account.',
      actions: `<button type="button" class="btn btn-primary" data-action="select-add-type" data-type="login">${icon('plus', 17)}<span>Add a login</span></button>`,
    });
  } else {
    body = `
      <div class="list-head">
        <h2>Services</h2>
        <span class="list-count">${groups.length} service${groups.length === 1 ? '' : 's'} · ${esc(plural(totalAccounts, 'account'))}</span>
      </div>
      <div class="service-grid">${groups.map(serviceCardHtml).join('')}</div>`;
  }
  return `
    <div class="view-head">
      <div>
        <h1 class="view-title">${esc(heading.title)}</h1>
        <p class="view-desc">${esc(heading.desc)}</p>
      </div>
      ${groups.length ? sortSelectHtml('Sort services') : ''}
    </div>
    ${body}`;
}

function renderItemsView() {
  const view = state.view;
  const heading = VIEW_HEADINGS[view];
  const query = state.search.trim();
  const hasQuery = query.length > 0;
  if (view === 'login') return renderLoginsView({ query, hasQuery });

  const counts = countItems(state.data.items);
  const selected = selectItems(state.data.items, { view, query: state.search, sort: state.sort });

  let title = heading.title;
  let desc = heading.desc;
  if (hasQuery) {
    title = 'Search results';
    desc = `${plural(selected.length, 'item')} in ${view === 'all' ? 'your vault' : 'favorites'} matching “${query}”.`;
  }

  const tools = sortSelectHtml();

  let body = '';
  if (selected.length === 0) {
    if (hasQuery) {
      body = emptyStateHtml({
        iconName: 'search',
        title: 'No matches found',
        text: `Nothing in this view matches “${query}”. Try fewer or different words—search looks through names, usernames, URLs, and notes.`,
        actions: `<button type="button" class="btn btn-secondary" data-action="clear-search">${icon('x', 16)}<span>Clear search</span></button>`,
      });
    } else if (view === 'all') {
      body = emptyStateHtml({
        iconName: 'shield-lock',
        title: 'Your vault is ready',
        text: 'Add your first login, bank account, or secure note. Everything is encrypted on this device before it is stored.',
        actions: `<button type="button" class="btn btn-primary" data-action="new-item">${icon('plus', 17)}<span>Add your first item</span></button>`,
      });
    } else if (view === 'favorites') {
      body = emptyStateHtml({
        iconName: 'star',
        title: 'No favorites yet',
        text: 'Tap the star on any login, bank account, or note to keep it here for quick access.',
        actions: `<button type="button" class="btn btn-secondary" data-action="go-view" data-view="all">${icon('shield-lock', 16)}<span>Browse all items</span></button>`,
      });
    } else {
      const meta = ITEM_TYPES[view];
      const emptyCopy = {
        bank: { text: 'Keep account numbers, IFSC or routing codes, net-banking details, and linked contact information encrypted.', button: 'Add a bank account' },
        note: { text: 'Store recovery codes, private text, or anything you would rather not leave in a plain notes app.', button: 'Add a secure note' },
      }[view];
      body = emptyStateHtml({
        iconName: meta.icon,
        title: `No ${meta.plural.toLowerCase()} yet`,
        text: emptyCopy.text,
        actions: `<button type="button" class="btn btn-primary" data-action="select-add-type" data-type="${view}">${icon('plus', 17)}<span>${esc(emptyCopy.button)}</span></button>`,
      });
    }
  } else {
    const listTitle = hasQuery
      ? 'Matching items'
      : view === 'all'
        ? 'All items'
        : 'Favorite items';
    body = `
      <div class="list-head">
        <h2>${esc(listTitle)}</h2>
        <span class="list-count">${plural(selected.length, 'item')}</span>
      </div>
      <div class="item-grid">${selected.map(itemCardHtml).join('')}</div>`;
  }

  return `
    <div class="view-head">
      <div>
        <h1 class="view-title">${esc(title)}</h1>
        <p class="view-desc">${esc(desc)}</p>
      </div>
      ${tools}
    </div>
    ${view === 'all' && !hasQuery ? renderStatsHtml(counts) : ''}
    ${body}`;
}

/* ==========================================================================
   Settings view
   ========================================================================== */

function optionsHtml(values, current, labeler) {
  return values
    .map((value) => `<option value="${value}" ${value === current ? 'selected' : ''}>${esc(labeler(value))}</option>`)
    .join('');
}

function renderSettingsView() {
  const prefs = state.prefs;
  const autoLockLabel = (value) =>
    value === 0 ? 'Never (not recommended)' : `${value} minute${value === 1 ? '' : 's'}`;
  const clipLabel = (value) => (value === 0 ? 'Never (not recommended)' : `${value} seconds`);
  return `
    <div class="view-head">
      <div>
        <h1 class="view-title">${esc(VIEW_HEADINGS.settings.title)}</h1>
        <p class="view-desc">${esc(VIEW_HEADINGS.settings.desc)}</p>
      </div>
    </div>
    <div class="settings-layout">
      <section class="settings-card" aria-labelledby="settings-security-title">
        <div class="settings-head">
          <div class="settings-head-icon">${icon('shield-lock', 20)}</div>
          <div>
            <h2 id="settings-security-title">Security</h2>
            <p>Locking and clipboard rules for this browser. Reloading or closing the tab always locks the vault.</p>
          </div>
        </div>
        <div class="settings-row">
          <div class="settings-row-copy">
            <p class="settings-row-title" id="setting-autolock-label">Auto-lock after inactivity</p>
            <p class="settings-row-desc">The vault locks itself after this much time without activity on this tab. The in-memory key is wiped on lock.</p>
          </div>
          <div class="settings-control">
            <select class="input input-compact" id="setting-autolock" data-change="setting-autolock" aria-labelledby="setting-autolock-label">
              ${optionsHtml(AUTO_LOCK_OPTIONS, prefs.autoLockMinutes, autoLockLabel)}
            </select>
          </div>
        </div>
        <div class="settings-row">
          <div class="settings-row-copy">
            <p class="settings-row-title" id="setting-clipboard-label">Clear clipboard after copying secrets</p>
            <p class="settings-row-desc">Copied passwords, usernames, account numbers, and other secrets are cleared from the clipboard after this long. Best effort—clipboard managers may keep history.</p>
          </div>
          <div class="settings-control">
            <select class="input input-compact" id="setting-clipboard" data-change="setting-clipboard" aria-labelledby="setting-clipboard-label">
              ${optionsHtml(CLIPBOARD_OPTIONS, prefs.clipboardClearSeconds, clipLabel)}
            </select>
          </div>
        </div>
        <div class="settings-row">
          <div class="settings-row-copy">
            <p class="settings-row-title">Master password</p>
            <p class="settings-row-desc">Re-wraps your vault key with a fresh salt and new password. Existing items stay as they are; older backups still need the password that protected them.</p>
          </div>
          <div class="settings-control">
            <button type="button" class="btn btn-secondary" data-action="open-change-password">${icon('key', 16)}<span>Change master password</span></button>
          </div>
        </div>
      </section>

      <section class="settings-card" aria-labelledby="settings-drive-title">
        <div class="settings-head">
          <div class="settings-head-icon">${icon('cloud', 20)}</div>
          <div>
            <h2 id="settings-drive-title">Encrypted Google Drive backup</h2>
            <p>Upload only the encrypted vault envelope to VaultKeys’s private app folder in your own Google Drive. Google never receives your master password or plaintext.</p>
          </div>
        </div>
        <div class="drive-panel" style="border-top: 0; padding-top: 0">
          <div class="field">
            <label for="drive-client-id">Google OAuth Client ID</label>
            <div class="client-row">
              <input class="input" id="drive-client-id" type="text" inputmode="url" autocomplete="off" spellcheck="false" placeholder="1234…apps.googleusercontent.com" value="${esc(prefs.drive.clientId)}" aria-describedby="drive-client-hint" />
              <button type="button" class="btn btn-secondary" data-action="save-drive-client">${icon('check', 16)}<span>Save Client ID</span></button>
            </div>
            <p class="field-hint" id="drive-client-hint">From your own Google Cloud project. It is not a secret and is stored only in this browser’s preferences.</p>
          </div>
          <div class="settings-row" style="border-top: 0; padding-top: 0.25rem; padding-bottom: 0.25rem">
            <div class="settings-row-copy">
              <p class="settings-row-title" id="drive-auto-label">Auto-backup after changes</p>
              <p class="settings-row-desc">Uploads a fresh encrypted copy shortly after each change while the vault is unlocked and Drive is connected. It never overwrites a changed Drive backup without asking.</p>
            </div>
            <label class="switch">
              <input type="checkbox" id="drive-auto-backup" data-change="drive-auto-backup" aria-labelledby="drive-auto-label" ${prefs.drive.autoBackup ? 'checked' : ''} />
              <span class="switch-track"></span>
            </label>
          </div>
          <div class="drive-panel" data-drive-panel style="border-top: 0; padding-top: 0">
            <div data-drive-status></div>
            <div data-drive-actions class="drive-actions"></div>
            <div data-drive-error></div>
            <ul class="drive-meta" data-drive-meta></ul>
          </div>
          <details class="setup-details">
            <summary>How to connect Google Drive (one-time setup)</summary>
            <div class="setup-body">
              <ol>
                <li>Open the <a href="https://console.cloud.google.com/" target="_blank" rel="noopener noreferrer">Google Cloud Console</a> and create or select a project.</li>
                <li>Enable the <strong>Google Drive API</strong> for that project (APIs &amp; Services → Library).</li>
                <li>Configure the <strong>OAuth consent screen</strong> as External. While the app is in Testing, add your own Google account as a test user. VaultKeys only keeps a short-lived access token in memory, so no refresh token is needed.</li>
                <li>Create an OAuth client ID of type <strong>Web application</strong>, then add this exact origin under <strong>Authorized JavaScript origins</strong>:
                  <div class="origin-copy-row">
                    <span class="inline-code">${esc(window.location.origin)}</span>
                    <button type="button" class="btn btn-ghost btn-sm" data-action="copy-origin">${icon('copy', 14)}<span>Copy origin</span></button>
                  </div>
                </li>
                <li>Paste the Client ID above, save it, then choose <strong>Connect Google Drive</strong>. Allow pop-ups for this site when Google opens its sign-in window.</li>
              </ol>
              <p style="margin: 0.85rem 0 0">VaultKeys requests only <span class="inline-code">drive.appdata</span>, which lets it see and manage its own hidden backup file—not the rest of your Drive. If you open VaultKeys from another address (for example your phone), add that origin here too.</p>
            </div>
          </details>
        </div>
      </section>

      <section class="settings-card" aria-labelledby="settings-backup-title">
        <div class="settings-head">
          <div class="settings-head-icon">${icon('file-up', 20)}</div>
          <div>
            <h2 id="settings-backup-title">Encrypted file backup</h2>
            <p>Download a snapshot of your encrypted vault or restore one from your computer. The file holds only ciphertext—store it anywhere—but only the password that protected it can open it.</p>
          </div>
        </div>
        <div class="callout warn">${icon('alert-triangle', 17)}<span><strong>Backups and password changes.</strong> A backup always needs the master password that was active when it was created. After changing your master password, make a fresh backup.</span></div>
        <div class="file-actions">
          <button type="button" class="btn btn-secondary" data-action="export-backup">${icon('download', 17)}<span>Export encrypted backup</span></button>
          <button type="button" class="btn btn-ghost" data-action="restore-file">${icon('file-up', 17)}<span>Restore from file</span></button>
        </div>
      </section>

      <section class="settings-card" aria-labelledby="settings-privacy-title">
        <div class="settings-head">
          <div class="settings-head-icon">${icon('shield-check', 20)}</div>
          <div>
            <h2 id="settings-privacy-title">Privacy &amp; honest limits</h2>
            <p>What VaultKeys protects, and what it cannot protect you from.</p>
          </div>
        </div>
        <ul class="privacy-list">
          <li>${icon('check', 17)}<span><strong>Encrypted at rest.</strong> Items are sealed with AES-256-GCM; your master password is hardened with Argon2id (64 MiB, 3 passes). Storage and Drive hold only ciphertext. The envelope still reveals its format, KDF settings, timestamps, and approximate size.</span></li>
          <li>${icon('check', 17)}<span><strong>Your password is the only key.</strong> VaultKeys has no account system, no backdoor, and no way to reset or recover your master password. If you forget it, the vault and backups are unrecoverable.</span></li>
          <li>${icon('check', 17)}<span><strong>Device boundaries.</strong> While unlocked, decrypted items live in this tab’s memory. Malware, browser extensions, clipboard managers, screen capture, or someone using your unlocked device can read them. Auto-lock and clipboard clearing are best-effort safeguards.</span></li>
          <li>${icon('check', 17)}<span><strong>Backups are snapshots.</strong> Google Drive sync is last-write-wins with a conflict prompt, not real-time merging. Auto-backup runs only while this vault is unlocked and open, and Google sees backup metadata such as timestamps.</span></li>
          <li>${icon('check', 17)}<span><strong>No tracking or third-party scripts.</strong> VaultKeys has no accounts, telemetry, or ads. It contacts Google only when you use Drive backup, to load Google Identity Services and call the Drive API. Your web host can see ordinary request logs when the app is served over the web.</span></li>
        </ul>
      </section>
    </div>`;
}

/* ==========================================================================
   Drive status widgets (sidebar mini, banner, settings panel)
   ========================================================================== */

function driveConfigured() {
  return Boolean(state.prefs.drive.clientId.trim());
}

function driveConnected() {
  return Boolean(state.drive.backup?.isConnected());
}

function driveMiniHtml() {
  const configured = driveConfigured();
  const connected = driveConnected();
  let dot = '';
  let sub = 'Not configured';
  if (state.drive.conflict) {
    dot = 'warn';
    sub = 'Backup conflict — review';
  } else if (state.drive.lastError) {
    dot = 'err';
    sub = state.drive.lastError.code === 'SESSION_EXPIRED' ? 'Needs reconnect' : 'Needs attention';
  } else if (state.drive.busy) {
    dot = 'warn';
    sub = 'Working…';
  } else if (!configured) {
    dot = '';
    sub = 'Not configured';
  } else if (connected) {
    dot = 'ok';
    sub = state.prefs.drive.lastSyncedUpdatedAt
      ? `Synced ${formatRelative(state.prefs.drive.lastSyncedUpdatedAt)}`
      : 'Connected — not backed up yet';
  } else {
    dot = state.prefs.drive.autoBackup || state.prefs.drive.fileId ? 'warn' : '';
    sub = 'Tap to connect';
  }
  return `<span class="status-dot ${dot}" aria-hidden="true"></span>
    <span class="drive-mini-copy">
      <span class="drive-mini-title">Drive backup</span>
      <span class="drive-mini-sub">${esc(sub)}</span>
    </span>`;
}

function bannerHtml() {
  if (state.storageError) {
    return `<div class="drive-banner" role="alert">
      ${icon('alert-triangle', 18)}
      <div class="drive-banner-text"><strong>Recent changes aren’t saved.</strong> ${esc(state.storageError)}</div>
      <button type="button" class="btn btn-secondary btn-sm" data-action="retry-save">${icon('refresh', 15)}<span>Retry save</span></button>
    </div>`;
  }
  if (state.drive.conflict) {
    return `<div class="drive-banner" role="status">
      ${icon('alert-triangle', 18)}
      <div class="drive-banner-text"><strong>Backup conflict.</strong> Google Drive has a backup that changed since this device last synced. Review both copies before anything is overwritten.</div>
      <button type="button" class="btn btn-secondary btn-sm" data-action="review-conflict">${icon('cloud', 15)}<span>Review conflict</span></button>
    </div>`;
  }
  if (state.drive.lastError) {
    const err = state.drive.lastError;
    const primary =
      err.code === 'SESSION_EXPIRED'
        ? `<button type="button" class="btn btn-secondary btn-sm" data-action="drive-connect">${icon('cloud', 15)}<span>Connect</span></button>`
        : `<button type="button" class="btn btn-secondary btn-sm" data-action="retry-backup">${icon('refresh', 15)}<span>Retry</span></button>`;
    return `<div class="drive-banner" role="alert">
      ${icon('alert-triangle', 18)}
      <div class="drive-banner-text"><strong>${err.code === 'SESSION_EXPIRED' ? 'Drive backup paused.' : 'Drive backup needs attention.'}</strong> ${esc(err.message)}</div>
      ${primary}
      <button type="button" class="btn btn-ghost btn-sm" data-action="go-settings">Settings</button>
      <button type="button" class="icon-btn sm" data-action="dismiss-drive-error" aria-label="Dismiss Drive warning">${icon('x', 15)}</button>
    </div>`;
  }
  return '';
}

function refreshDrivePanel() {
  const panel = document.querySelector('[data-drive-panel]');
  if (!panel) return;
  const statusEl = panel.querySelector('[data-drive-status]');
  const actionsEl = panel.querySelector('[data-drive-actions]');
  const errorEl = panel.querySelector('[data-drive-error]');
  const metaEl = panel.querySelector('[data-drive-meta]');
  const prefs = state.prefs.drive;
  const configured = driveConfigured();
  const connected = driveConnected();
  const busy = state.drive.busy;
  const conflict = state.drive.conflict;
  const err = state.drive.lastError;

  let dot = '';
  let title = 'Drive backup is not configured';
  let sub = 'Add your Google OAuth Client ID, save it, then connect Google Drive.';
  if (!configured) {
    dot = '';
  } else if (conflict) {
    dot = 'warn';
    title = connected ? 'Connected — backup conflict needs review' : 'Backup conflict needs review';
    sub = 'Google Drive has a copy that changed since this device last synced. Restore it or overwrite it explicitly.';
  } else if (busy) {
    dot = 'warn';
    title = 'Talking to Google Drive…';
    sub = 'Complete any Google prompt. Only encrypted data is uploaded.';
  } else if (err && !connected) {
    dot = 'err';
    title = 'Not connected';
    sub = err.message;
  } else if (connected) {
    dot = 'ok';
    title = 'Connected to Google Drive';
    sub = prefs.lastSyncedUpdatedAt
      ? `Last backup ${formatRelative(prefs.lastRemoteModifiedTime || prefs.lastSyncedUpdatedAt)}. Auto-backup runs after changes while connected.`
      : 'No encrypted backup has been uploaded from this device yet. Choose “Back up now” to create one.';
  } else {
    dot = 'warn';
    title = 'Not connected';
    sub = 'Connect to upload encrypted backups or to restore a backup from this Google account.';
  }
  if (statusEl) {
    statusEl.innerHTML = `
      <div class="drive-status">
        <span class="status-dot ${dot}" aria-hidden="true"></span>
        <div class="drive-status-copy">
          <p class="drive-status-title">${esc(title)}</p>
          <p class="drive-status-sub">${esc(sub)}</p>
        </div>
      </div>`;
  }

  if (actionsEl) {
    let actions = '';
    if (!configured) {
      actions = `<button type="button" class="btn btn-secondary" disabled>${icon('cloud', 17)}<span>Connect Google Drive</span></button>`;
    } else if (!connected) {
      actions = `<button type="button" class="btn btn-primary" data-action="drive-connect" ${busy ? 'disabled' : ''}>${busy ? '<span class="btn-spinner"></span>' : icon('cloud', 17)}<span>${busy ? 'Working…' : 'Connect Google Drive'}</span></button>`;
    } else {
      if (conflict) {
        actions += `<button type="button" class="btn btn-secondary" data-action="review-conflict" ${busy ? 'disabled' : ''}>${icon('alert-triangle', 16)}<span>Review conflict</span></button>`;
      }
      actions += `
        <button type="button" class="btn btn-primary" data-action="drive-backup" ${busy ? 'disabled' : ''}>${busy ? '<span class="btn-spinner"></span>' : icon('cloud-check', 17)}<span>${busy ? 'Working…' : 'Back up now'}</span></button>
        <button type="button" class="btn btn-ghost" data-action="drive-restore" ${busy ? 'disabled' : ''}>${icon('download', 16)}<span>Restore from Drive</span></button>
        <button type="button" class="btn btn-danger-ghost" data-action="drive-disconnect" ${busy ? 'disabled' : ''}>${icon('log-out', 16)}<span>Disconnect</span></button>`;
    }
    actionsEl.innerHTML = actions;
  }

  if (errorEl) {
    let notice = '';
    if (conflict) {
      notice += `<div class="callout warn">${icon('alert-triangle', 17)}<span><strong>Backup conflict.</strong> The Drive backup was modified ${esc(formatRelative(conflict.remote?.modifiedTime))} (${esc(formatDateTime(conflict.remote?.modifiedTime))}), and this device last synced a different version. Review before replacing either copy.</span></div>`;
    }
    if (err) {
      notice += `<div class="callout warn">${icon('alert-triangle', 17)}<span><strong>Last Drive error:</strong> ${esc(err.message)}</span></div>`;
    }
    errorEl.innerHTML = notice;
  }

  if (metaEl) {
    const current = Boolean(prefs.lastSyncedUpdatedAt && state.envelope?.updatedAt === prefs.lastSyncedUpdatedAt);
    let localState = 'Not backed up yet';
    if (current) localState = 'None — backup matches this device';
    else if (prefs.lastSyncedUpdatedAt) localState = 'Pending backup';
    else if (state.data?.items?.length === 0) localState = 'Nothing to back up yet';
    const rows = [
      ['Last Drive backup', prefs.lastRemoteModifiedTime ? `${formatRelative(prefs.lastRemoteModifiedTime)} (${formatDateTime(prefs.lastRemoteModifiedTime)})` : 'Never'],
      ['Local changes since backup', localState],
      ['Backup file', prefs.fileId ? `${BACKUP_FILENAME} (private app folder)` : 'Not created yet'],
      ['Auto-backup', prefs.autoBackup ? (connected ? 'On — after each change' : 'On — once connected') : 'Off'],
    ];
    metaEl.innerHTML = rows.map(([label, value]) => `<li><span>${esc(label)}</span><strong>${esc(value)}</strong></li>`).join('');
  }
}

function refreshDriveUi() {
  if (state.screen !== 'vault') return;
  const mini = vaultRoot.querySelector('[data-drive-mini]');
  if (mini) mini.innerHTML = driveMiniHtml();
  const slot = vaultRoot.querySelector('[data-drive-banner-slot]');
  if (slot) slot.innerHTML = bannerHtml();
  refreshDrivePanel();
}

function preloadGoogleIfConfigured() {
  if (state.prefs.drive.clientId.trim() && !globalThis.google?.accounts?.oauth2) {
    loadGoogleIdentity().catch(() => {});
  }
}

/* ==========================================================================
   Modal + confirm infrastructure
   ========================================================================== */

let modalReturnFocus = null;
let confirmReturnFocus = null;

function updateModalOpen() {
  document.body.classList.toggle('modal-open', Boolean(state.modal || state.confirm));
}

function getFocusable(container) {
  return [...container.querySelectorAll(
    'a[href], button:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
  )].filter((node) => node.getClientRects().length > 0 && !node.closest('[hidden]'));
}

function focusModalRoot(root) {
  const modal = root.querySelector('.modal');
  if (!modal) return;
  const target = modal.querySelector('[data-autofocus]') || modal;
  target.focus({ preventScroll: true });
}

function openModal(config, { keepReturnFocus = false } = {}) {
  if (!keepReturnFocus || !state.modal) {
    modalReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
  }
  state.modal = config;
  renderModal();
  updateModalOpen();
}

function closeModal({ skipFocus = false, force = false } = {}) {
  if (!state.modal) return;
  if (state.modal.busy && !force) return;
  const wasType = state.modal.type;
  if (wasType === 'restore-password') state.pendingRestore = null;
  state.modal = null;
  modalRoot.innerHTML = '';
  updateModalOpen();
  if (skipFocus) {
    modalReturnFocus = null;
    return;
  }
  const target = modalReturnFocus;
  modalReturnFocus = null;
  if (target && target.isConnected && !target.closest('[hidden]')) target.focus({ preventScroll: true });
  else document.getElementById('main-content')?.focus?.({ preventScroll: true });
}

function closeAllOverlays() {
  if (state.confirm) {
    const c = state.confirm;
    state.confirm = null;
    confirmRoot.innerHTML = '';
    confirmReturnFocus = null;
    c.resolve(false);
  }
  state.modal = null;
  modalRoot.innerHTML = '';
  modalReturnFocus = null;
  state.pendingRestore = null;
  updateModalOpen();
}

function confirmDialog({ title, message, confirmLabel = 'Confirm', cancelLabel = 'Cancel', danger = false }) {
  if (state.confirm) finishConfirm(false);
  return new Promise((resolve) => {
    confirmReturnFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    state.confirm = { title, message, confirmLabel, cancelLabel, danger, resolve };
    renderConfirm();
    updateModalOpen();
    focusModalRoot(confirmRoot);
  });
}

function renderConfirm() {
  if (!state.confirm) {
    confirmRoot.innerHTML = '';
    return;
  }
  const c = state.confirm;
  confirmRoot.innerHTML = `
    <div class="modal-backdrop" data-confirm-backdrop>
      <div class="modal confirm-modal" role="alertdialog" aria-modal="true" aria-labelledby="confirm-title" aria-describedby="confirm-message" tabindex="-1">
        <div class="confirm-icon ${c.danger ? 'danger' : ''}">${icon(c.danger ? 'alert-triangle' : 'shield-check', 24)}</div>
        <h2 class="modal-title" id="confirm-title">${esc(c.title)}</h2>
        <p class="confirm-message" id="confirm-message">${esc(c.message)}</p>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-action="confirm-cancel" data-autofocus>${esc(c.cancelLabel)}</button>
          <button type="button" class="btn ${c.danger ? 'btn-danger' : 'btn-primary'}" data-action="confirm-accept">${esc(c.confirmLabel)}</button>
        </div>
      </div>
    </div>`;
}

function finishConfirm(value) {
  const c = state.confirm;
  if (!c) return;
  state.confirm = null;
  confirmRoot.innerHTML = '';
  updateModalOpen();
  const target = confirmReturnFocus;
  confirmReturnFocus = null;
  if (target && target.isConnected && !target.closest('[hidden]')) target.focus({ preventScroll: true });
  else if (state.modal) focusModalRoot(modalRoot);
  else document.getElementById('main-content')?.focus?.({ preventScroll: true });
  c.resolve(Boolean(value));
  if (state.confirm && state.modal) focusModalRoot(confirmRoot);
}

function renderModal() {
  const m = state.modal;
  if (!m) {
    modalRoot.innerHTML = '';
    return;
  }
  let html = '';
  switch (m.type) {
    case 'type-chooser':
      html = typeChooserModalHtml();
      break;
    case 'editor':
      html = editorModalHtml(m);
      break;
    case 'detail':
      html = detailModalHtml(m);
      break;
    case 'restore-password':
      html = restorePasswordModalHtml(m);
      break;
    case 'change-password':
      html = changePasswordModalHtml(m);
      break;
    case 'conflict':
      html = conflictModalHtml();
      break;
    default:
      html = '';
  }
  if (!html) {
    modalRoot.innerHTML = '';
    return;
  }
  modalRoot.innerHTML = `<div class="modal-backdrop" data-modal-backdrop>${html}</div>`;
  focusModalRoot(modalRoot);
  if (m.type === 'editor') updateAllEditorStrengths();
}

function setBtnBusy(btn, busy, label = 'Working…') {
  if (!btn) return;
  if (busy) {
    if (!btn.dataset.idleHtml) btn.dataset.idleHtml = btn.innerHTML;
    btn.disabled = true;
    btn.classList.add('is-busy');
    btn.innerHTML = `<span class="btn-spinner"></span><span>${esc(label)}</span>`;
  } else {
    btn.disabled = false;
    btn.classList.remove('is-busy');
    if (btn.dataset.idleHtml) {
      btn.innerHTML = btn.dataset.idleHtml;
      delete btn.dataset.idleHtml;
    }
  }
}

/* ==========================================================================
   Add-item chooser
   ========================================================================== */

function openTypeChooser() {
  openModal({ type: 'type-chooser' });
}

function typeChooserModalHtml() {
  return `
    <div class="modal modal-wide" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1">
      <div class="modal-head">
        <div class="modal-head-copy">
          <h2 class="modal-title" id="modal-title">Add something new</h2>
          <p class="modal-sub">Choose what you want to save. Everything is encrypted before it is stored.</p>
        </div>
        <button type="button" class="icon-btn modal-close" data-action="close-modal" aria-label="Close dialog">${icon('x', 20)}</button>
      </div>
      <div class="type-grid" style="margin-top: 0.4rem">
        ${TYPE_ORDER.map((type, index) => {
          const meta = ITEM_TYPES[type];
          return `
            <button type="button" class="type-option" data-action="choose-type" data-type="${type}" ${index === 0 ? 'data-autofocus' : ''}>
              <span class="item-icon ${TYPE_TINT[type]}">${icon(meta.icon, 19)}</span>
              <span>
                <strong>${esc(meta.label)}</strong>
                <span class="desc">${esc(meta.addDescription)}</span>
              </span>
            </button>`;
        }).join('')}
      </div>
    </div>`;
}

/* ==========================================================================
   Add / edit item modal
   ========================================================================== */

const NAME_PLACEHOLDERS = Object.freeze({
  bank: 'e.g. HDFC savings account',
  note: 'e.g. Passport recovery codes, home Wi-Fi',
});

function normalizeEditorValues(type, values) {
  const fields = defaultFields(type);
  if (values && typeof values.fields === 'object' && values.fields) {
    for (const key of Object.keys(fields)) {
      if (values.fields[key] !== undefined && values.fields[key] !== null) fields[key] = String(values.fields[key]);
    }
  }
  return { name: String(values?.name ?? ''), fields };
}

function openEditor(type, itemId = null, { keepReturnFocus = false, service = '' } = {}) {
  if (!ITEM_TYPES[type]) return;
  if (itemId) {
    const item = findItem(state.data, itemId);
    if (!item) {
      toast('That item no longer exists.', 'error');
      return;
    }
    openModal(
      {
        type: 'editor',
        itemType: type,
        itemId,
        mode: 'edit',
        values: normalizeEditorValues(type, { name: item.name, fields: item.fields }),
        errors: {},
        reveal: {},
        busy: false,
      },
      { keepReturnFocus },
    );
  } else {
    const values = normalizeEditorValues(type, null);
    if (type === 'login' && service) values.fields.service = service;
    openModal(
      {
        type: 'editor',
        itemType: type,
        itemId: null,
        mode: 'add',
        values,
        errors: {},
        reveal: {},
        busy: false,
      },
      { keepReturnFocus },
    );
  }
}

function renderEditorFieldHtml(field, modal) {
  const key = field.key;
  const value = modal.values.fields[key] ?? '';
  const error = modal.errors[key] || '';
  const id = `editor-${key}`;
  // Fields with a default always hold a value, and some labels already say
  // "(optional)" — don't add a redundant badge there.
  const optional = !field.required && field.default === undefined && !/\(optional\)/i.test(field.label);
  const describedBy = [];
  if (field.helper) describedBy.push(`${id}-helper`);
  if (error) describedBy.push(`${id}-error`);
  const attrs = [
    `id="${id}"`,
    `data-editor-field="${key}"`,
    `placeholder="${esc(field.placeholder || '')}"`,
    `autocomplete="${esc(field.autocomplete || 'off')}"`,
    'spellcheck="false"',
    field.inputmode ? `inputmode="${esc(field.inputmode)}"` : '',
    field.key === 'service' ? 'list="editor-service-options" data-autofocus' : '',
    describedBy.length ? `aria-describedby="${describedBy.join(' ')}"` : '',
  ]
    .filter(Boolean)
    .join(' ');

  let control = '';
  if (field.type === 'textarea') {
    control = `<textarea class="input" rows="${field.rows || 4}" ${attrs}>${esc(value)}</textarea>`;
  } else if (field.type === 'select') {
    const selected = String(value || field.default || '');
    control = `<select class="input" ${attrs}>
      ${(field.options || []).map((option) => `<option value="${esc(option)}" ${selected === String(option) ? 'selected' : ''}>${esc(option)}</option>`).join('')}
    </select>`;
  } else if (field.type === 'password') {
    const revealed = Boolean(modal.reveal[key]);
    control = `<div class="input-group">
      <input class="input" type="${revealed ? 'text' : 'password'}" value="${esc(value)}" ${attrs} />
      <div class="input-actions">
        <button type="button" class="icon-btn" data-action="editor-toggle-reveal" data-field="${key}" aria-label="${revealed ? 'Hide' : 'Show'} ${esc(field.label)}" title="${revealed ? 'Hide' : 'Show'}" aria-pressed="${revealed}">${icon(revealed ? 'eye-off' : 'eye', 18)}</button>
      </div>
    </div>`;
  } else if (field.type === 'number') {
    control = `<input class="input" type="number" value="${esc(value)}" ${attrs} min="${field.min ?? ''}" max="${field.max ?? ''}" step="${field.step ?? 1}" />`;
  } else {
    const inputType = field.type === 'url' ? 'url' : 'text';
    control = `<input class="input" type="${inputType}" value="${esc(value)}" ${attrs} />`;
  }

  return `
    <div class="field ${error ? 'has-error' : ''}" data-field-wrapper="${key}">
      <label for="${id}">${esc(field.label)}${optional ? '<span class="field-optional">Optional</span>' : ''}</label>
      ${control}
      ${field.helper ? `<p class="field-hint" id="${id}-helper">${esc(field.helper)}</p>` : ''}
      ${field.type === 'password' ? `<p class="field-strength" data-editor-strength="${key}" data-score="0"></p>` : ''}
      <p class="field-error" id="${id}-error" data-error-for="${key}" ${error ? '' : 'hidden'}>${esc(error)}</p>
    </div>`;
}

function renderSchemaFieldsHtml(type, modal) {
  const fields = FIELD_SCHEMAS[type];
  let html = '';
  let index = 0;
  while (index < fields.length) {
    const field = fields[index];
    if (field.half) {
      const group = [];
      while (index < fields.length && fields[index].half) {
        group.push(fields[index]);
        index += 1;
      }
      const cols = group.length >= 3 ? 'cols-3' : 'cols-2';
      html += `<div class="field-row ${cols}">${group.map((f) => renderEditorFieldHtml(f, modal)).join('')}</div>`;
    } else {
      html += renderEditorFieldHtml(field, modal);
      index += 1;
    }
  }
  return html;
}

function editorModalHtml(m) {
  const meta = ITEM_TYPES[m.itemType];
  const isEdit = m.mode === 'edit';
  const label = meta.label.toLowerCase();
  const isLogin = m.itemType === 'login';
  const serviceSuggestions = isLogin
    ? [...new Set(groupLoginsByService(state.data.items, { sort: 'name' }).map((group) => group.service))]
    : [];
  return `
    <div class="modal modal-editor" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1">
      <div class="modal-head">
        <div class="item-icon lg ${TYPE_TINT[m.itemType]}">${icon(meta.icon, 22)}</div>
        <div class="modal-head-copy">
          <h2 class="modal-title" id="modal-title">${isEdit ? `Edit ${esc(label)}` : `New ${esc(label)}`}</h2>
          <p class="modal-sub">${esc(meta.addDescription)}. Encrypted on this device.</p>
        </div>
        <button type="button" class="icon-btn modal-close" data-action="close-modal" aria-label="Close dialog">${icon('x', 20)}</button>
      </div>
      <form id="editor-form" data-form="editor" novalidate autocomplete="off">
        <div class="form-error" data-editor-form-error role="alert" ${m.errors._form ? '' : 'hidden'}>${icon('alert-triangle', 16)}<span>${esc(m.errors._form || '')}</span></div>
        <div class="form-grid">
          ${
            isLogin
              ? ''
              : `<div class="field ${m.errors.name ? 'has-error' : ''}" data-field-wrapper="name">
            <label for="editor-name">Name</label>
            <input class="input" id="editor-name" data-editor-field="name" type="text" maxlength="120" placeholder="${esc(NAME_PLACEHOLDERS[m.itemType])}" autocomplete="off" spellcheck="false" value="${esc(m.values.name)}" data-autofocus />
            <p class="field-error" data-error-for="name" ${m.errors.name ? '' : 'hidden'}>${esc(m.errors.name || '')}</p>
          </div>`
          }
          ${renderSchemaFieldsHtml(m.itemType, m)}
          ${
            isLogin
              ? `<datalist id="editor-service-options">${serviceSuggestions.map((service) => `<option value="${esc(service)}"></option>`).join('')}</datalist>`
              : ''
          }
        </div>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-action="close-modal">Cancel</button>
          <button type="submit" class="btn btn-primary" ${m.busy ? 'disabled' : ''}>
            ${m.busy ? '<span class="btn-spinner"></span>' : icon('check', 17)}
            <span>${m.busy ? 'Encrypting…' : isEdit ? 'Save changes' : `Add ${esc(label)}`}</span>
          </button>
        </div>
      </form>
    </div>`;
}

function updateEditorStrengthDom(key, value) {
  const node = modalRoot.querySelector(`[data-editor-strength="${key}"]`);
  if (!node) return;
  if (!value) {
    node.dataset.score = '0';
    node.textContent = '';
    return;
  }
  const info = scorePassword(value);
  node.dataset.score = String(info.score);
  node.textContent = `${info.label} · ≈ ${info.bits} bits`;
}

function updateAllEditorStrengths() {
  const m = state.modal;
  if (!m || m.type !== 'editor') return;
  for (const node of modalRoot.querySelectorAll('[data-editor-strength]')) {
    updateEditorStrengthDom(node.dataset.editorStrength, m.values.fields[node.dataset.editorStrength] ?? '');
  }
}

function clearEditorFieldErrorDom(key) {
  const wrapper = modalRoot.querySelector(`[data-field-wrapper="${key}"]`);
  if (!wrapper) return;
  wrapper.classList.remove('has-error');
  const errorNode = wrapper.querySelector(`[data-error-for="${key}"]`);
  if (errorNode) {
    errorNode.hidden = true;
    errorNode.textContent = '';
  }
}

function showEditorErrorsDom(errors) {
  const form = document.getElementById('editor-form');
  if (!form) return;
  let firstInvalid = null;
  for (const wrapper of form.querySelectorAll('.field')) wrapper.classList.remove('has-error');
  for (const errorNode of form.querySelectorAll('.field-error')) {
    errorNode.hidden = true;
    errorNode.textContent = '';
  }
  const formError = form.querySelector('[data-editor-form-error]');
  if (formError) {
    if (errors._form) {
      formError.hidden = false;
      formError.innerHTML = `${icon('alert-triangle', 16)}<span>${esc(errors._form)}</span>`;
    } else {
      formError.hidden = true;
      formError.innerHTML = '';
    }
  }
  for (const [key, message] of Object.entries(errors)) {
    if (key === '_form') continue;
    const wrapper = form.querySelector(`[data-field-wrapper="${key}"]`);
    if (!wrapper) continue;
    wrapper.classList.add('has-error');
    const errorNode = wrapper.querySelector(`[data-error-for="${key}"]`);
    if (errorNode) {
      errorNode.textContent = message;
      errorNode.hidden = false;
    }
    if (!firstInvalid) firstInvalid = wrapper.querySelector('input, textarea, select');
  }
  if (firstInvalid) firstInvalid.focus({ preventScroll: false });
  else if (errors._form) form.closest('.modal')?.focus({ preventScroll: true });
}

function setEditorInputReveal(key, revealed) {
  const m = state.modal;
  if (!m || m.type !== 'editor') return;
  m.reveal[key] = revealed;
  const input = modalRoot.querySelector(`#editor-${key}`);
  if (input) input.type = revealed ? 'text' : 'password';
  const btn = modalRoot.querySelector(`[data-action="editor-toggle-reveal"][data-field="${key}"]`);
  if (btn) {
    const label = getField(m.itemType, key)?.label || key;
    btn.innerHTML = icon(revealed ? 'eye-off' : 'eye', 18);
    btn.setAttribute('aria-label', `${revealed ? 'Hide' : 'Show'} ${label}`);
    btn.title = revealed ? 'Hide' : 'Show';
    btn.setAttribute('aria-pressed', String(revealed));
  }
}

function handleEditorToggleReveal(key) {
  const m = state.modal;
  if (!m || m.type !== 'editor') return;
  setEditorInputReveal(key, !m.reveal[key]);
}

function handleEditorFieldInput(el) {
  const m = state.modal;
  if (!m || m.type !== 'editor') return;
  const key = el.dataset.editorField;
  if (!key) return;
  if (key === 'name') m.values.name = el.value;
  else m.values.fields[key] = el.value;
  if (m.errors[key]) {
    delete m.errors[key];
    clearEditorFieldErrorDom(key);
  }
  if (modalRoot.querySelector(`[data-editor-strength="${key}"]`)) {
    updateEditorStrengthDom(key, el.value);
  }
}

async function submitEditorForm(form) {
  const m = state.modal;
  if (!m || m.type !== 'editor' || m.busy) return;
  const session = state.session;
  for (const el of form.querySelectorAll('[data-editor-field]')) {
    const key = el.dataset.editorField;
    if (key === 'name') m.values.name = el.value;
    else m.values.fields[key] = el.value;
  }

  let item;
  const isNew = m.mode === 'add';
  // vault.js expects a flat { name, [fieldKey]: value } input object.
  const itemInput = { ...m.values.fields, name: m.values.name };
  try {
    if (isNew) {
      item = addItem(state.data, m.itemType, itemInput);
      m.itemId = item.id;
      m.mode = 'edit';
    } else {
      item = updateItem(state.data, m.itemId, itemInput);
    }
  } catch (error) {
    const errors = {};
    if (error instanceof VaultValidationError) errors[error.field || '_form'] = error.message;
    else errors._form = error?.message || 'Check the form and try again.';
    m.errors = errors;
    showEditorErrorsDom(errors);
    return;
  }

  m.values = normalizeEditorValues(m.itemType, { name: item.name, fields: item.fields });
  m.errors = {};
  m.busy = true;
  const submitBtn = form.querySelector('button[type="submit"]');
  setBtnBusy(submitBtn, true, 'Encrypting…');

  const result = await persistData();
  if (session !== state.session) return;
  if (!result.ok) {
    m.busy = false;
    m.errors = {
      _form:
        state.storageError ||
        'Your change is only in this tab’s memory and could not be saved. Export a backup or free storage, then try again.',
    };
    renderModal();
    return;
  }

  m.busy = false;
  closeModal({ force: true, skipFocus: true });
  if (isNew) {
    if (state.view !== 'all' && state.view !== item.type) state.view = item.type;
    state.search = '';
  }
  // Adding or moving a login keeps the user on that service's page.
  if (item.type === 'login' && state.view === 'login') {
    state.service = serviceKey(item.fields.service);
  }
  renderView();
  document.getElementById('main-content')?.focus({ preventScroll: true });
  toast(isNew ? 'Item added and encrypted.' : 'Changes saved and encrypted.', 'success');
}

/* ==========================================================================
   Item detail modal
   ========================================================================== */

function detailFieldHtml(item, field, revealedSet) {
  const isSensitive = Boolean(field.sensitive);
  const revealed = revealedSet.has(field.key);
  const raw = item.fields[field.key] ?? '';
  const display = isSensitive && !revealed ? maskSecret(raw, Boolean(field.partial)) : raw;
  const mono = field.type === 'password' || isSensitive || field.type === 'number' || field.type === 'select';
  const cls = ['detail-value', mono ? 'mono' : '', isSensitive && !revealed ? 'masked' : ''].filter(Boolean).join(' ');
  let valueHtml;
  if (field.type === 'url' && /^https?:\/\//i.test(raw)) {
    valueHtml = `<a class="detail-value detail-link" href="${esc(raw)}" target="_blank" rel="noopener noreferrer">${esc(raw)} ${icon('external-link', 14)}</a>`;
  } else {
    valueHtml = `<div class="${cls}">${esc(display)}</div>`;
  }
  let actions = '';
  if (isSensitive) {
    actions += `<button type="button" class="icon-btn sm" data-action="detail-toggle-reveal" data-key="${field.key}" aria-label="${revealed ? 'Hide' : 'Reveal'} ${esc(field.label)}" title="${revealed ? 'Hide' : 'Reveal'}" aria-pressed="${revealed}">${icon(revealed ? 'eye-off' : 'eye', 18)}</button>`;
  }
  if (field.copy) {
    actions += `<button type="button" class="icon-btn sm" data-action="detail-copy" data-key="${field.key}" aria-label="Copy ${esc(field.label)}" title="Copy ${esc(field.label)}">${icon('copy', 17)}</button>`;
  }
  return `
    <div class="detail-field" data-detail-field="${field.key}">
      <div class="detail-label"><span>${esc(field.label)}</span></div>
      <div class="detail-value-row">
        ${valueHtml}
        ${actions ? `<div class="detail-inline-actions">${actions}</div>` : ''}
      </div>
    </div>`;
}

function detailModalHtml(m) {
  const item = findItem(state.data, m.itemId);
  if (!item) return '';
  const meta = ITEM_TYPES[item.type];
  const title = itemTitle(item);
  const fields = detailFields(item);
  const isLogin = item.type === 'login';
  const subParts = [meta.label];
  if (isLogin && item.fields.service) subParts.push(item.fields.service);
  if (isLogin && String(item.fields.tag ?? '').trim() && String(item.fields.username ?? '').trim()) {
    subParts.push(String(item.fields.username).trim());
  }
  subParts.push(`Updated ${formatRelative(item.updatedAt)}`);
  if (item.favorite) subParts.push('Favorite');
  return `
    <div class="modal modal-detail" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1">
      <div class="modal-head">
        <div class="item-icon lg ${TYPE_TINT[item.type]}">${icon(meta.icon, 22)}</div>
        <div class="modal-head-copy">
          <h2 class="modal-title" id="modal-title">${esc(title)}</h2>
          <p class="modal-sub">${esc(subParts.join(' · '))}</p>
        </div>
        <button type="button" class="icon-btn modal-close" data-action="close-modal" aria-label="Close dialog">${icon('x', 20)}</button>
      </div>
      <div class="detail-fields">
        ${fields.map((field) => detailFieldHtml(item, field, m.revealed)).join('')}
      </div>
      <div class="modal-actions">
        <button type="button" class="btn btn-danger-ghost" data-action="detail-delete" data-id="${esc(item.id)}">${icon('trash', 16)}<span>${isLogin ? 'Remove account' : 'Delete'}</span></button>
        <span class="spacer"></span>
        <button type="button" class="btn btn-ghost" data-action="close-modal">Close</button>
        <button type="button" class="btn btn-primary" data-action="detail-edit" data-id="${esc(item.id)}">${icon('edit', 16)}<span>${isLogin ? 'Edit account' : 'Edit item'}</span></button>
      </div>
    </div>`;
}

function openDetail(itemId) {
  const item = findItem(state.data, itemId);
  if (!item) {
    toast('That item no longer exists.', 'error');
    return;
  }
  openModal({ type: 'detail', itemId, revealed: new Set() });
}

function toggleDetailReveal(key) {
  const m = state.modal;
  if (!m || m.type !== 'detail') return;
  const item = findItem(state.data, m.itemId);
  if (!item) return;
  const field = getField(item.type, key);
  if (!field?.sensitive) return;
  const nowRevealed = !m.revealed.has(key);
  if (nowRevealed) m.revealed.add(key);
  else m.revealed.delete(key);
  const wrapper = modalRoot.querySelector(`[data-detail-field="${key}"]`);
  if (!wrapper) return;
  const valueEl = wrapper.querySelector('.detail-value');
  if (valueEl) {
    valueEl.textContent = nowRevealed ? item.fields[key] : maskSecret(item.fields[key], Boolean(field.partial));
    valueEl.classList.toggle('masked', !nowRevealed);
  }
  const btn = wrapper.querySelector('[data-action="detail-toggle-reveal"]');
  if (btn) {
    btn.innerHTML = icon(nowRevealed ? 'eye-off' : 'eye', 18);
    btn.setAttribute('aria-label', `${nowRevealed ? 'Hide' : 'Reveal'} ${field.label}`);
    btn.title = nowRevealed ? 'Hide' : 'Reveal';
    btn.setAttribute('aria-pressed', String(nowRevealed));
  }
}

function copyDetailField(key) {
  const m = state.modal;
  if (!m || m.type !== 'detail') return;
  const item = findItem(state.data, m.itemId);
  const field = item ? getField(item.type, key) : null;
  if (!item || !field) return;
  copyText(item.fields[key] ?? '', {
    sensitive: Boolean(field.sensitive),
    label: `Copied ${field.label.toLowerCase()}`,
  });
}

async function deleteItemFlow(itemId) {
  const item = findItem(state.data, itemId);
  if (!item) return;
  const isLogin = item.type === 'login';
  const title = itemTitle(item);
  const service = isLogin ? String(item.fields.service || '').trim() : '';
  const ok = await confirmDialog({
    title: isLogin ? `Remove “${title}”${service ? ` from ${service}` : ''}?` : `Delete “${title}”?`,
    message: isLogin
      ? 'This removes the account from this service and from future backups. Existing backups keep their own encrypted copy. This cannot be undone.'
      : 'This removes the item from this device and from future backups. Existing backups keep their own encrypted copy. This cannot be undone.',
    confirmLabel: isLogin ? 'Remove account' : 'Delete item',
    danger: true,
  });
  if (!ok) return;
  const session = state.session;
  if (!deleteItem(state.data, itemId)) return;
  const m = state.modal;
  if (m?.type === 'detail' && m.itemId === itemId) closeModal({ force: true, skipFocus: true });
  renderView();
  document.getElementById('main-content')?.focus({ preventScroll: true });
  toast(isLogin ? 'Account removed.' : 'Item deleted.', 'success');
  const result = await persistData();
  if (session === state.session && !result.ok && !result.stale) {
    toast(state.storageError || 'The item is gone from this session, but the deletion could not be saved.', 'error');
  }
}

function toggleFavoriteFlow(itemId) {
  const session = state.session;
  try {
    toggleFavorite(state.data, itemId);
  } catch {
    return;
  }
  renderView();
  const again = vaultRoot.querySelector(`.star-btn[data-id="${itemId}"]`);
  if (again) again.focus({ preventScroll: true });
  else document.getElementById('main-content')?.focus({ preventScroll: true });
  persistData().then((result) => {
    if (session === state.session && !result.ok && !result.stale) {
      toast(state.storageError || 'Favorite could not be saved.', 'error');
    }
  });
}

/* ==========================================================================
   Restore encrypted backup (password step)
   ========================================================================== */

function openRestorePasswordModal() {
  if (!state.pendingRestore) {
    toast('Choose an encrypted backup first.', 'info');
    return;
  }
  openModal({ type: 'restore-password', busy: false, error: '' }, { keepReturnFocus: true });
}

function restorePasswordModalHtml(m) {
  const pending = state.pendingRestore;
  if (!pending) return '';
  const localExists = Boolean(state.envelope) || state.localCorrupt;
  const sourceLabel =
    pending.source === 'drive' ? `Google Drive · ${BACKUP_FILENAME}` : pending.filename || 'Encrypted backup file';
  return `
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1">
      <div class="modal-head">
        <div class="modal-head-copy">
          <h2 class="modal-title" id="modal-title">Restore encrypted backup</h2>
          <p class="modal-sub">Enter the master password that protected this backup.</p>
        </div>
        <button type="button" class="icon-btn modal-close" data-action="close-modal" aria-label="Close dialog">${icon('x', 20)}</button>
      </div>
      <div class="backup-summary">${icon('file-up', 17)}<span><strong>${esc(sourceLabel)}</strong> · encrypted ${esc(formatDateTime(pending.envelope.updatedAt))}</span></div>
      <div class="callout warn restore-warning">${icon('alert-triangle', 17)}<span><strong>${localExists ? 'Restoring replaces the vault saved in this browser.' : 'This will become the vault on this device.'}</strong> Use the password that was active when this backup was made. If you changed your master password later, that is the previous password.</span></div>
      <form id="restore-password-form" data-form="restore-password" novalidate>
        <div class="field">
          <label for="restore-password">Backup master password</label>
          <div class="input-group">
            <input class="input" id="restore-password" name="password" type="password" autocomplete="off" placeholder="Password for this backup" spellcheck="false" data-autofocus />
            <div class="input-actions">
              <button type="button" class="icon-btn" data-action="toggle-password" data-target="restore-password" aria-label="Show password" title="Show password">${icon('eye', 18)}</button>
            </div>
          </div>
        </div>
        <div class="form-error" data-restore-error role="alert" ${m.error ? '' : 'hidden'} style="margin-top: 0.9rem; margin-bottom: 0">${icon('alert-triangle', 16)}<span>${esc(m.error || '')}</span></div>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-action="close-modal">Cancel</button>
          <button type="submit" class="btn btn-primary">${icon('lock', 17)}<span>Decrypt &amp; restore</span></button>
        </div>
      </form>
    </div>`;
}

async function submitRestorePassword(form) {
  const m = state.modal;
  if (!m || m.type !== 'restore-password' || m.busy) return;
  const pending = state.pendingRestore;
  if (!pending) return;
  const pwInput = form.querySelector('#restore-password');
  const errorEl = form.querySelector('[data-restore-error]');
  const showErr = (message) => {
    errorEl.innerHTML = `${icon('alert-triangle', 16)}<span>${esc(message)}</span>`;
    errorEl.hidden = false;
  };
  errorEl.hidden = true;
  const password = pwInput.value;
  if (!password) {
    showErr('Enter the master password for this backup.');
    pwInput.focus();
    return;
  }

  const session = state.session;
  m.busy = true;
  const submitBtn = form.querySelector('button[type="submit"]');
  setBtnBusy(submitBtn, true, 'Decrypting…');
  const cancelBtn = form.querySelector('[data-action="close-modal"]');
  if (cancelBtn) cancelBtn.disabled = true;

  try {
    let result;
    try {
      result = await unlockEnvelope(pending.envelope, password);
    } catch (error) {
      if (session !== state.session) return;
      if (error?.code === 'INVALID_PASSWORD') {
        showErr('Incorrect password for this backup. Check for typos, or try the master password that was active when it was made.');
      } else if (error?.code === 'CORRUPTED_VAULT') {
        showErr('This backup is corrupted or has been tampered with, so it cannot be restored.');
      } else {
        showErr(error?.message || 'Could not decrypt this backup.');
      }
      pwInput.value = '';
      pwInput.focus();
      return;
    }
    if (session !== state.session) {
      wipeBytes(result.vaultKey);
      return;
    }

    let data;
    try {
      data = sanitizeVaultData(result.data);
    } catch {
      wipeBytes(result.vaultKey);
      showErr('The decrypted backup does not contain a valid VaultKeys vault.');
      return;
    }

    try {
      saveStoredEnvelope(pending.envelope);
    } catch (error) {
      wipeBytes(result.vaultKey);
      showErr(error?.message || 'Could not save the restored vault in this browser.');
      return;
    }

    // Point of no return: replace the in-memory vault with the restored one.
    if (state.vaultKey) wipeBytes(state.vaultKey);
    state.vaultKey = result.vaultKey;
    state.data = data;
    state.envelope = pending.envelope;
    state.screen = 'vault';
    state.localCorrupt = false;
    state.unlockReason = '';
    state.pendingAuthError = '';
    state.storageError = null;
    state.authTab = 'create';
    state.session += 1;
    state.view = 'all';
    state.service = null;
    state.search = '';
    state.sort = 'recent';
    state.drive.conflict = null;
    state.drive.lastError = null;
    state.drive.busy = false;

    const prefsDrive = state.prefs.drive;
    if (pending.source === 'drive' && pending.remote) {
      prefsDrive.fileId = pending.remote.id || '';
      prefsDrive.lastRemoteModifiedTime = pending.remote.modifiedTime || '';
      prefsDrive.lastSyncedUpdatedAt = pending.envelope.updatedAt;
    } else {
      // A file restore resets the Drive baseline so a later backup will ask
      // before overwriting whatever is already in Google Drive.
      prefsDrive.fileId = '';
      prefsDrive.lastRemoteModifiedTime = '';
      prefsDrive.lastSyncedUpdatedAt = '';
    }
    savePrefs(state.prefs);

    const restoredFrom = pending.source;
    state.modal = null;
    state.pendingRestore = null;
    modalRoot.innerHTML = '';
    modalReturnFocus = null;
    updateModalOpen();
    lastActivity = Date.now();
    renderApp();
    toast(
      restoredFrom === 'drive'
        ? 'Vault restored from your Google Drive backup.'
        : 'Vault restored from the encrypted file.',
      'success',
    );
  } finally {
    if (state.modal === m) {
      m.busy = false;
      setBtnBusy(submitBtn, false);
      if (cancelBtn) cancelBtn.disabled = false;
    }
  }
}

/* ==========================================================================
   Change master password modal
   ========================================================================== */

function openChangePasswordModal() {
  openModal({ type: 'change-password', busy: false });
}

function paintStrength(meter, info, { emptyLabel = '', emptyFeedback = '' } = {}) {
  if (!meter) return;
  meter.dataset.score = info ? String(info.score) : '0';
  const label = meter.querySelector('[data-strength-label]');
  const bits = meter.querySelector('[data-strength-bits]');
  const feedback = meter.querySelector('[data-strength-feedback]');
  if (label) label.textContent = info ? info.label : emptyLabel;
  if (bits) bits.textContent = info ? `≈ ${info.bits} bits of entropy` : '';
  if (feedback) feedback.textContent = info ? info.feedback : emptyFeedback;
}

function updateChangeStrengthDom() {
  const meter = document.getElementById('change-strength');
  if (!meter) return;
  const next = document.getElementById('change-new-password')?.value || '';
  const confirm = document.getElementById('change-confirm-password')?.value || '';
  const info = next ? scorePassword(next) : null;
  paintStrength(meter, info, {
    emptyLabel: 'Enter a new master password',
    emptyFeedback: `Use at least ${MASTER_PASSWORD_MIN_LENGTH} characters. A long, unique passphrase works well.`,
  });
  const rule = document.querySelector('[data-change-rule="match"]');
  if (rule) rule.classList.toggle('is-done', Boolean(next) && next === confirm);
}

function changePasswordModalHtml(m) {
  const passwordField = (id, label, autofocus = false) => `
    <div class="field">
      <label for="${id}">${label}</label>
      <div class="input-group">
        <input class="input" id="${id}" type="password" autocomplete="off" spellcheck="false" ${autofocus ? 'data-autofocus' : ''} />
        <div class="input-actions">
          <button type="button" class="icon-btn" data-action="toggle-password" data-target="${id}" aria-label="Show password" title="Show password">${icon('eye', 18)}</button>
        </div>
      </div>
    </div>`;
  return `
    <div class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1">
      <div class="modal-head">
        <div class="modal-head-copy">
          <h2 class="modal-title" id="modal-title">Change master password</h2>
          <p class="modal-sub">Your items stay exactly as they are. VaultKeys verifies your current password and re-wraps only the vault key with a new password and fresh salt.</p>
        </div>
        <button type="button" class="icon-btn modal-close" data-action="close-modal" aria-label="Close dialog" ${m.busy ? 'disabled' : ''}>${icon('x', 20)}</button>
      </div>
      <form id="change-password-form" data-form="change-password" novalidate>
        <div class="form-grid">
          ${passwordField('change-current-password', 'Current master password', true)}
          <div class="field">
            ${passwordField('change-new-password', 'New master password')}
            <div class="strength" id="change-strength" data-score="0" aria-live="polite">
              <div class="strength-bars" aria-hidden="true"><span></span><span></span><span></span><span></span></div>
              <div class="strength-meta">
                <span class="strength-label" data-strength-label>Enter a new master password</span>
                <span data-strength-bits></span>
              </div>
              <p class="strength-feedback" data-strength-feedback>Use at least ${MASTER_PASSWORD_MIN_LENGTH} characters. A long, unique passphrase works well.</p>
            </div>
            <ul class="rules" aria-label="New password checks">
              <li class="rule" data-change-rule="match"><span class="rule-mark">${icon('check', 11)}</span>Both new passwords match</li>
            </ul>
          </div>
          ${passwordField('change-confirm-password', 'Confirm new master password')}
        </div>
        <div class="form-error" data-change-error role="alert" hidden style="margin-top: 1rem; margin-bottom: 0">${icon('alert-triangle', 16)}<span></span></div>
        <div class="callout warn" style="margin-top: 1rem">${icon('alert-triangle', 17)}<span>Older backups still require the password that protected them. After changing your password, make a new backup and keep it somewhere safe.</span></div>
        <div class="modal-actions">
          <button type="button" class="btn btn-ghost" data-action="close-modal" ${m.busy ? 'disabled' : ''}>Cancel</button>
          <button type="submit" class="btn btn-primary" ${m.busy ? 'disabled' : ''}>${m.busy ? '<span class="btn-spinner"></span><span>Re-encrypting…</span>' : `${icon('key', 17)}<span>Change master password</span>`}</button>
        </div>
      </form>
    </div>`;
}

async function submitChangePassword(form) {
  const m = state.modal;
  if (!m || m.type !== 'change-password' || m.busy) return;
  const errorEl = form.querySelector('[data-change-error]');
  const showErr = (message) => {
    errorEl.innerHTML = `${icon('alert-triangle', 16)}<span>${esc(message)}</span>`;
    errorEl.hidden = false;
    const modal = form.closest('.modal');
    if (modal) {
      modal.classList.remove('shake');
      void modal.offsetWidth;
      modal.classList.add('shake');
    }
  };
  errorEl.hidden = true;
  const currentInput = form.querySelector('#change-current-password');
  const nextInput = form.querySelector('#change-new-password');
  const confirmInput = form.querySelector('#change-confirm-password');
  const current = currentInput.value;
  const next = nextInput.value;
  const confirm = confirmInput.value;

  if (!current) {
    showErr('Enter your current master password.');
    currentInput.focus();
    return;
  }
  const validation = validateMasterPassword(next);
  let message = '';
  if (!validation.ok) message = validation.reasons.join(' ');
  else if (next === current) message = 'Choose a master password that is different from your current one.';
  else if (next !== confirm) message = 'The new master passwords do not match.';
  if (message) {
    showErr(message);
    if (!validation.ok || next !== confirm) {
      if (!validation.ok) nextInput.focus();
      else confirmInput.focus();
    } else {
      nextInput.focus();
    }
    return;
  }

  const session = state.session;
  m.busy = true;
  const submitBtn = form.querySelector('button[type="submit"]');
  const cancelBtn = form.querySelector('[data-action="close-modal"]');
  setBtnBusy(submitBtn, true, 'Re-encrypting…');
  form.querySelectorAll('[data-action="close-modal"], .modal-close').forEach((btn) => {
    btn.disabled = true;
  });

  try {
    await persistChain.catch(() => {});
    if (session !== state.session) return;

    let rawKey;
    try {
      rawKey = await unwrapVaultKey(state.envelope, current);
    } catch (error) {
      if (session !== state.session) return;
      if (error?.code === 'INVALID_PASSWORD') showErr('Current master password is incorrect.');
      else showErr(error?.message || 'Could not verify the current master password.');
      currentInput.value = '';
      currentInput.focus();
      return;
    }
    if (session !== state.session) {
      wipeBytes(rawKey);
      return;
    }

    let nextEnvelope;
    try {
      const timestamp = nextIsoTimestamp(state.envelope.updatedAt);
      nextEnvelope = await rewrapEnvelope(state.envelope, next, state.vaultKey, timestamp);
    } finally {
      wipeBytes(rawKey);
    }
    if (session !== state.session) return;

    saveStoredEnvelope(nextEnvelope);
    state.envelope = nextEnvelope;
    state.storageError = null;
    state.modal = null;
    modalRoot.innerHTML = '';
    modalReturnFocus = null;
    updateModalOpen();
    refreshDriveUi();
    scheduleAutoBackup();
    document.getElementById('main-content')?.focus({ preventScroll: true });
    toast(
      'Master password changed. Back up again so your latest backup uses the new password—older backups still need the old one.',
      'success',
    );
  } catch (error) {
    if (session !== state.session) return;
    showErr(error?.message || 'Could not change the master password. Your old password is still active.');
  } finally {
    if (state.modal === m) {
      m.busy = false;
      setBtnBusy(submitBtn, false);
      if (cancelBtn) cancelBtn.disabled = false;
      form.querySelectorAll('.modal-close').forEach((btn) => {
        btn.disabled = false;
      });
    }
  }
}

/* ==========================================================================
   Drive conflict modal
   ========================================================================== */

function openConflictModal() {
  if (!state.drive.conflict) {
    toast('No backup conflict to review.', 'info');
    return;
  }
  openModal({ type: 'conflict' });
}

function conflictModalHtml() {
  const conflict = state.drive.conflict;
  if (!conflict) return '';
  const connected = driveConnected();
  return `
    <div class="modal modal-wide" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1">
      <div class="modal-head">
        <div class="item-icon lg tint-auth">${icon('alert-triangle', 22)}</div>
        <div class="modal-head-copy">
          <h2 class="modal-title" id="modal-title">Backup conflict</h2>
          <p class="modal-sub">Both copies are encrypted. Choose which one should win—VaultKeys will not overwrite a changed Drive backup on its own.</p>
        </div>
        <button type="button" class="icon-btn modal-close" data-action="close-modal" aria-label="Close dialog">${icon('x', 20)}</button>
      </div>
      <div class="restore-options">
        <div class="restore-block">
          <p class="restore-block-title">${icon('smartphone', 18)}<span>This device</span></p>
          <p>Local vault last changed <strong>${esc(formatDateTime(conflict.localUpdatedAt))}</strong> (${esc(formatRelative(conflict.localUpdatedAt))}).</p>
        </div>
        <div class="restore-block">
          <p class="restore-block-title">${icon('cloud', 18)}<span>Google Drive backup</span></p>
          <p>Drive copy last modified <strong>${esc(formatDateTime(conflict.remote?.modifiedTime))}</strong> (${esc(formatRelative(conflict.remote?.modifiedTime))}). It was uploaded by another session or device.</p>
        </div>
      </div>
      <div class="callout warn" style="margin-top: 1rem">${icon('alert-triangle', 17)}<span><strong>Restoring the Drive copy</strong> replaces this device’s vault after you enter that backup’s master password. <strong>Overwriting Drive</strong> replaces the Drive backup with this device’s vault. Nothing changes until you choose.</span></div>
      <div class="modal-actions">
        <button type="button" class="btn btn-ghost" data-action="close-modal" data-autofocus>Decide later</button>
        <span class="spacer"></span>
        <button type="button" class="btn btn-danger-ghost" data-action="conflict-restore">${icon('download', 16)}<span>Restore Drive copy</span></button>
        <button type="button" class="btn btn-primary" data-action="conflict-overwrite">${icon('cloud-check', 16)}<span>Overwrite Drive with this device</span></button>
      </div>
      <p class="field-hint" style="margin-top: 0.75rem; text-align: right">${connected ? 'Google Drive is connected for this session.' : 'Restoring will ask you to connect Google Drive again if the session expired.'}</p>
    </div>`;
}

/* ==========================================================================
   Google Drive orchestration
   ========================================================================== */

let autoBackupTimer = null;
let lastActivity = Date.now();
let locking = false;

function ensureDriveClient() {
  const clientId = state.prefs.drive.clientId.trim();
  if (!state.drive.backup || state.drive.backup.clientId !== clientId) {
    state.drive.backup = new GoogleDriveBackup(clientId);
  }
  return state.drive.backup;
}

function handleDriveError(error, { silent = false } = {}) {
  const err =
    error instanceof DriveError
      ? error
      : new DriveError('UNKNOWN', error?.message || 'Google Drive request failed. Try again.');
  if (err.code === 'SESSION_EXPIRED') state.drive.backup?.invalidateSession();
  state.drive.lastError = { code: err.code, message: err.message };
  if (state.screen === 'vault') {
    refreshDriveUi();
    if (!silent) toast(err.message, 'error');
  } else if (!silent) {
    toast(err.message, 'error');
  }
}

async function connectDrive() {
  if (state.drive.busy) return false;
  const clientId = state.prefs.drive.clientId.trim();
  if (!clientId) {
    handleDriveError(new DriveError('NOT_CONFIGURED', 'Add and save a Google OAuth Client ID in Settings first.'), {
      silent: state.screen !== 'vault',
    });
    return false;
  }

  // Loading Google Identity Services takes a network round trip. Do it in a
  // click of its own so the next click can open Google's pop-up directly
  // inside the user gesture (avoiding pop-up blockers).
  if (!globalThis.google?.accounts?.oauth2) {
    // Keep any existing Drive warning/banner in place while the script loads so
    // its Connect button stays available for the second click.
    state.drive.busy = true;
    if (state.screen === 'vault') refreshDriveUi();
    let failure = null;
    try {
      await loadGoogleIdentity();
    } catch (error) {
      failure =
        error instanceof DriveError
          ? error
          : new DriveError('GIS_BLOCKED', 'Could not load Google sign-in. Check your connection and content blockers.');
    }
    state.drive.busy = false;
    if (!failure) {
      if (state.screen === 'vault') refreshDriveUi();
      toast('Google sign-in is ready. Select Connect again to continue.', 'info');
      return false;
    }
    handleDriveError(failure, { silent: state.screen !== 'vault' });
    return false;
  }

  state.drive.busy = true;
  state.drive.lastError = null;
  if (state.screen === 'vault') refreshDriveUi();
  try {
    const drive = ensureDriveClient();
    await drive.connect();
    return true;
  } catch (error) {
    handleDriveError(error, { silent: state.screen !== 'vault' });
    return false;
  } finally {
    state.drive.busy = false;
    if (state.screen === 'vault') refreshDriveUi();
    if (state.modal?.type === 'conflict') {
      const modal = modalRoot.querySelector('.modal');
      if (modal) focusModalRoot(modalRoot);
    }
  }
}

function cancelAutoBackup() {
  clearTimeout(autoBackupTimer);
  autoBackupTimer = null;
}

function scheduleAutoBackup(delay = AUTO_BACKUP_DELAY) {
  cancelAutoBackup();
  if (state.screen !== 'vault') return;
  if (!state.prefs.drive.autoBackup) return;
  if (!driveConfigured()) return;
  if (state.drive.conflict) return;
  autoBackupTimer = window.setTimeout(async () => {
    autoBackupTimer = null;
    if (state.screen !== 'vault' || !state.prefs.drive.autoBackup || !driveConfigured()) return;
    if (state.drive.conflict) return;
    if (state.drive.busy) {
      scheduleAutoBackup(2500);
      return;
    }
    await performDriveBackup({ silent: true });
  }, delay);
}

async function performDriveBackup({ force = false, silent = false } = {}) {
  if (state.screen !== 'vault' || !state.envelope) return { ok: false, code: 'NOT_UNLOCKED' };
  if (!driveConfigured()) {
    if (!silent) toast('Add and save a Google OAuth Client ID in Settings first.', 'error');
    return { ok: false, code: 'NOT_CONFIGURED' };
  }
  if (state.drive.busy) {
    if (silent) scheduleAutoBackup(2500);
    return { ok: false, code: 'BUSY' };
  }
  // This attempt supersedes any pending auto-backup timer (for example a
  // debounce armed before a manual backup). Changes saved while this upload
  // is in flight schedule a fresh timer on their own.
  cancelAutoBackup();
  const session = state.session;
  const drive = ensureDriveClient();
  if (!drive.isConnected()) {
    const error = new DriveError(
      'SESSION_EXPIRED',
      silent ? 'Connect Google Drive to resume backups from this device.' : 'Connect Google Drive first, then try again.',
    );
    handleDriveError(error, { silent: !silent ? false : true });
    return { ok: false, code: error.code };
  }

  state.drive.busy = true;
  state.drive.lastError = null;
  refreshDriveUi();
  try {
    // Wait for any queued local save so the backup is of the latest envelope.
    await persistChain.catch(() => {});
    if (session !== state.session || state.screen !== 'vault') return { ok: false, stale: true };
    if (state.storageError) {
      throw new DriveError(
        'STORAGE',
        'Recent changes could not be saved in this browser, so the Drive backup was not updated. Free storage, then try again.',
      );
    }

    const localEnvelope = state.envelope;
    const localJson = JSON.stringify(localEnvelope);
    const baseUpdatedAt = localEnvelope.updatedAt;
    const remote = await drive.findBackup();
    if (session !== state.session || state.screen !== 'vault') return { ok: false, stale: true };

    const remoteChanged = Boolean(remote) && remote.modifiedTime !== state.prefs.drive.lastRemoteModifiedTime;
    if (remote && remoteChanged && !force) {
      state.drive.conflict = {
        remote,
        localUpdatedAt: localEnvelope.updatedAt,
        detectedAt: Date.now(),
      };
      state.drive.lastError = null;
      refreshDriveUi();
      if (!silent) openConflictModal();
      return { ok: false, conflict: true };
    }

    state.drive.conflict = null;
    const targetId = remote?.id || state.prefs.drive.fileId || null;
    let uploaded;
    try {
      uploaded = await drive.uploadBackup(localJson, targetId);
    } catch (error) {
      if (error instanceof DriveError && error.code === 'FILE_NOT_FOUND' && targetId) {
        uploaded = await drive.uploadBackup(localJson, null);
      } else {
        throw error;
      }
    }
    if (session !== state.session || state.screen !== 'vault') return { ok: false, stale: true };

    state.prefs.drive.fileId = uploaded.id;
    state.prefs.drive.lastRemoteModifiedTime = uploaded.modifiedTime || new Date().toISOString();
    state.prefs.drive.lastSyncedUpdatedAt = baseUpdatedAt;
    savePrefs(state.prefs);
    state.drive.lastError = null;
    state.drive.conflict = null;
    state.drive.lastBackupAt = new Date().toISOString();
    refreshDriveUi();
    if (!silent) toast('Encrypted vault backed up to Google Drive.', 'success');
    if (state.envelope && state.envelope.updatedAt !== baseUpdatedAt && state.envelope) {
      scheduleAutoBackup();
    }
    return { ok: true, uploaded };
  } catch (error) {
    if (session === state.session) handleDriveError(error, { silent });
    return { ok: false, error };
  } finally {
    if (session === state.session) {
      state.drive.busy = false;
      refreshDriveUi();
    } else {
      state.drive.busy = false;
    }
  }
}

async function handleDriveConnectAction() {
  if (state.drive.busy) return;
  const ok = await connectDrive();
  if (ok) {
    if (state.modal?.type === 'conflict') renderModal();
    toast('Google Drive connected. Choose “Back up now” or “Restore from Drive”.', 'success');
  } else if (state.modal?.type === 'conflict') {
    renderModal();
  }
}

async function handleDriveDisconnectAction() {
  if (state.drive.busy) return;
  const ok = await confirmDialog({
    title: 'Disconnect Google Drive?',
    message:
      'VaultKeys will drop its in-memory Google session and revoke the access token. Your encrypted backup stays in Drive; reconnect anytime to back up or restore.',
    confirmLabel: 'Disconnect',
  });
  if (!ok) return;
  const session = state.session;
  const drive = ensureDriveClient();
  state.drive.busy = true;
  refreshDriveUi();
  try {
    await drive.disconnect();
    if (session !== state.session) return;
    state.drive.lastError = null;
    state.drive.conflict = null;
    if (state.modal?.type === 'conflict') closeModal({ force: true, skipFocus: true });
    toast('Google Drive disconnected.', 'success');
  } finally {
    if (session === state.session) {
      state.drive.busy = false;
      refreshDriveUi();
    }
  }
}

function saveDriveClientFromSettings() {
  const input = document.getElementById('drive-client-id');
  if (!(input instanceof HTMLInputElement)) return;
  const raw = input.value.trim();
  if (raw.length > 300) {
    toast('That Client ID looks too long. Paste only the Client ID value.', 'error');
    input.focus();
    return;
  }
  input.value = raw;
  if (raw === state.prefs.drive.clientId) {
    toast('Client ID is unchanged.', 'info');
    return;
  }
  state.prefs.drive.clientId = raw;
  savePrefs(state.prefs);
  state.drive.backup = null;
  state.drive.lastError = null;
  state.drive.conflict = null;
  state.drive.busy = false;
  refreshDriveUi();
  if (raw) {
    preloadGoogleIfConfigured();
    toast('Client ID saved. Connect Google Drive when you are ready.', 'success');
  } else {
    toast('Client ID removed. Google Drive backup is disconnected.', 'info');
  }
}

async function startDriveRestoreFlow() {
  if (state.drive.busy) return;
  if (!driveConnected()) {
    const ok = await connectDrive();
    if (!ok || !driveConnected()) return;
  }
  const session = state.session;
  const drive = ensureDriveClient();
  state.drive.busy = true;
  if (state.screen === 'vault') refreshDriveUi();
  try {
    const remote = await drive.findBackup();
    if (session !== state.session) return;
    if (!remote) {
      const message = 'No VaultKeys backup was found in this Google account’s private app folder.';
      if (state.modal?.type === 'conflict') {
        state.drive.conflict = null;
        closeModal({ force: true, skipFocus: true });
      }
      state.drive.busy = false;
      if (state.screen === 'vault') {
        refreshDriveUi();
        toast(`${message} Create a backup from a device first.`, 'info');
      } else {
        showRestoreError(`${message} Create a vault and upload a backup first.`);
      }
      return;
    }
    const envelope = await drive.downloadBackup(remote.id);
    if (session !== state.session) return;
    validateEnvelope(envelope);
    state.pendingRestore = { envelope, source: 'drive', filename: BACKUP_FILENAME, remote };
    state.drive.busy = false;
    if (state.screen === 'vault') refreshDriveUi();
    openRestorePasswordModal();
  } catch (error) {
    if (session !== state.session) return;
    state.drive.busy = false;
    handleDriveError(error, { silent: true });
    if (state.screen === 'vault') {
      refreshDriveUi();
      toast(error?.message || 'Could not download the backup from Google Drive.', 'error');
      if (state.modal?.type === 'conflict') focusModalRoot(modalRoot);
    } else {
      showRestoreError(error?.message || 'Could not download the backup from Google Drive.');
    }
  } finally {
    if (session === state.session) {
      state.drive.busy = false;
      if (state.screen === 'vault') refreshDriveUi();
    }
  }
}

async function handleAuthDriveRestore(btn) {
  const input = document.getElementById('auth-drive-client');
  const clientId = input instanceof HTMLInputElement ? input.value.trim() : '';
  if (input instanceof HTMLInputElement) input.value = clientId;
  if (!clientId) {
    showRestoreError('Enter your Google OAuth Client ID to connect Google Drive.');
    return;
  }
  if (clientId.length > 300) {
    showRestoreError('That Client ID looks too long. Paste only the Client ID value.');
    return;
  }
  if (clientId !== state.prefs.drive.clientId) {
    state.prefs.drive.clientId = clientId;
    savePrefs(state.prefs);
    state.drive.backup = null;
  }
  state.pendingAuthError = '';
  state.drive.lastError = null;
  setBtnBusy(btn, true, 'Connecting to Google…');
  let ok = false;
  try {
    ok = await connectDrive();
  } finally {
    if (btn.isConnected) setBtnBusy(btn, false);
  }
  if (!ok) {
    const message = state.drive.lastError?.message;
    if (message) showRestoreError(message);
    return;
  }
  await startDriveRestoreFlow();
}

async function handleConflictRestoreAction(btn) {
  if (state.drive.busy) return;
  const conflict = state.drive.conflict;
  if (!conflict) {
    closeModal({ force: true, skipFocus: true });
    return;
  }
  if (!driveConnected()) {
    const ok = await connectDrive();
    if (!ok || !driveConnected()) return;
  }
  const session = state.session;
  const drive = ensureDriveClient();
  state.drive.busy = true;
  refreshDriveUi();
  setBtnBusy(btn, true, 'Downloading…');
  try {
    const envelope = await drive.downloadBackup(conflict.remote.id);
    if (session !== state.session) return;
    validateEnvelope(envelope);
    state.pendingRestore = { envelope, source: 'drive', filename: BACKUP_FILENAME, remote: conflict.remote };
    state.drive.busy = false;
    refreshDriveUi();
    openRestorePasswordModal();
  } catch (error) {
    if (session !== state.session) return;
    state.drive.busy = false;
    handleDriveError(error, { silent: false });
  } finally {
    if (session === state.session) {
      state.drive.busy = false;
      refreshDriveUi();
      if (state.modal?.type === 'conflict' && state.drive.conflict === conflict) focusModalRoot(modalRoot);
    }
    if (btn.isConnected) setBtnBusy(btn, false);
  }
}

async function handleConflictOverwriteAction() {
  const conflict = state.drive.conflict;
  if (!conflict) {
    closeModal({ force: true, skipFocus: true });
    return;
  }
  const ok = await confirmDialog({
    title: 'Overwrite the Google Drive backup?',
    message: `The existing encrypted backup in Drive (last modified ${formatDateTime(conflict.remote?.modifiedTime)}) will be replaced with this device’s vault. The other device’s changes will be lost from Drive.`,
    confirmLabel: 'Overwrite Drive backup',
    danger: true,
  });
  if (!ok) return;
  if (state.modal?.type === 'conflict') closeModal({ force: true, skipFocus: true });
  await performDriveBackup({ force: true, silent: false });
}

async function exportEncryptedBackup() {
  if (state.screen !== 'vault' || !state.envelope) return;
  const session = state.session;
  await persistChain.catch(() => {});
  if (session !== state.session) return;
  if (state.storageError) {
    const result = await persistData();
    if (session !== state.session) return;
    if (!result.ok) {
      toast('Could not save your latest changes, so the export was stopped. Free storage or copy the unsaved changes first.', 'error');
      return;
    }
  }
  const json = JSON.stringify(state.envelope, null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 16);
  const filename = `vaultkeys-backup-${stamp}.svault`;
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = 'noopener';
  anchor.style.display = 'none';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 5000);
  toast('Encrypted backup downloaded. Keep it somewhere safe.', 'success');
}

/* ==========================================================================
   Backup file input
   ========================================================================== */

async function handleBackupFileChange(event) {
  const input = event.target;
  const file = input?.files && input.files[0];
  if (input) input.value = '';
  if (!file) return;
  try {
    if (file.size > MAX_BACKUP_FILE_BYTES) {
      throw new Error('That backup file is unexpectedly large (over 25 MB).');
    }
    const text = await file.text();
    let envelope;
    try {
      envelope = JSON.parse(text);
    } catch {
      throw new Error('That file is not a VaultKeys backup—it is not valid JSON.');
    }
    if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope) || envelope.format !== 'ciphernest-vault') {
      throw new Error('That file is not a VaultKeys encrypted backup. Choose a .svault or .json backup exported from this app.');
    }
    try {
      validateEnvelope(envelope);
    } catch (error) {
      throw new Error(error?.message || 'That file is not a valid VaultKeys encrypted backup.');
    }
    state.pendingRestore = { envelope, source: 'file', filename: file.name, remote: null };
    openRestorePasswordModal();
  } catch (error) {
    showRestoreError(error?.message || 'Could not read that backup file.');
  }
}

/* ==========================================================================
   Auth form handlers
   ========================================================================== */

async function handleCreateSubmit(form, submitBtn) {
  if (submitBtn?.disabled) return;
  clearAuthError('create-error');
  const password = form.querySelector('#create-password')?.value ?? '';
  const confirm = form.querySelector('#create-confirm')?.value ?? '';
  const ack = Boolean(form.querySelector('#create-ack')?.checked);
  const validation = validateMasterPassword(password);
  let message = '';
  if (!validation.ok) message = validation.reasons.join(' ');
  else if (password !== confirm) message = 'The master passwords do not match.';
  else if (!ack) message = 'Please confirm that you understand the master password cannot be recovered.';
  if (message) {
    showAuthError('create-error', message);
    if (!validation.ok) focusEl('#create-password');
    else if (password !== confirm) focusEl('#create-confirm');
    else focusEl('#create-ack');
    return;
  }

  setBtnBusy(submitBtn, true, 'Encrypting vault…');
  let result;
  try {
    const data = createVaultData();
    result = await createVaultEnvelope(password, data);
    try {
      saveStoredEnvelope(result.envelope);
    } catch (error) {
      wipeBytes(result.vaultKey);
      throw error;
    }
    state.envelope = result.envelope;
    state.vaultKey = result.vaultKey;
    state.data = data;
    state.session += 1;
    state.screen = 'vault';
    state.localCorrupt = false;
    state.unlockReason = '';
    state.pendingAuthError = '';
    state.authTab = 'create';
    state.view = 'all';
    state.service = null;
    state.search = '';
    state.sort = 'recent';
    state.storageError = null;
    state.drive.conflict = null;
    state.drive.lastError = null;
    state.drive.busy = false;
    state.drive.lastBackupAt = '';
    // A brand-new vault starts disconnected: drop any Google session opened
    // from the welcome screen and forget any baseline left by an older vault.
    if (state.drive.backup) {
      state.drive.backup.invalidateSession();
      state.drive.backup = null;
    }
    state.prefs.drive.fileId = '';
    state.prefs.drive.lastRemoteModifiedTime = '';
    state.prefs.drive.lastSyncedUpdatedAt = '';
    savePrefs(state.prefs);
    lastActivity = Date.now();
    renderApp();
    document.getElementById('main-content')?.focus({ preventScroll: true });
    toast('Vault created. Add your first item when you are ready.', 'success');
  } catch (error) {
    if (submitBtn?.isConnected) setBtnBusy(submitBtn, false);
    showAuthError('create-error', error?.message || 'Could not create the vault. Try again.');
  }
}

async function handleUnlockSubmit(form, submitBtn) {
  if (submitBtn?.disabled) return;
  clearAuthError('unlock-error');
  const input = form.querySelector('#unlock-password');
  if (!(input instanceof HTMLInputElement)) return;
  const password = input.value;
  if (!password) {
    showAuthError('unlock-error', 'Enter your master password.');
    input.focus();
    return;
  }
  setBtnBusy(submitBtn, true, 'Decrypting…');
  input.readOnly = true;
  try {
    const result = await unlockEnvelope(state.envelope, password);
    let data;
    try {
      data = sanitizeVaultData(result.data);
    } catch {
      wipeBytes(result.vaultKey);
      const error = new Error('The decrypted vault data is invalid. Restore a backup if you have one.');
      error.code = 'BAD_DATA';
      throw error;
    }
    state.vaultKey = result.vaultKey;
    state.data = data;
    state.session += 1;
    state.screen = 'vault';
    state.unlockReason = '';
    state.pendingAuthError = '';
    state.authTab = 'create';
    state.view = 'all';
    state.service = null;
    state.search = '';
    state.sort = 'recent';
    state.storageError = null;
    state.localCorrupt = false;
    state.drive.conflict = null;
    state.drive.lastError = null;
    state.drive.busy = false;
    lastActivity = Date.now();
    renderApp();
    document.getElementById('main-content')?.focus({ preventScroll: true });
    if (state.prefs.drive.autoBackup && driveConfigured() && state.prefs.drive.lastSyncedUpdatedAt) {
      scheduleAutoBackup(900);
    }
  } catch (error) {
    if (!document.body.contains(form)) return;
    setBtnBusy(submitBtn, false);
    input.readOnly = false;
    input.value = '';
    let message = error?.message || 'Could not unlock the vault.';
    if (error?.code === 'INVALID_PASSWORD') {
      message = 'Incorrect master password. Check for typos and try again.';
    } else if (error?.code === 'CORRUPTED_VAULT') {
      message = 'The vault data is corrupted or has been tampered with. Restore a backup if you have one.';
    }
    showAuthError('unlock-error', message);
    input.focus();
  }
}

/* ==========================================================================
   Lock / idle handling
   ========================================================================== */

async function lockVault(reason = 'manual', { force = false } = {}) {
  if (locking || state.screen !== 'vault') return;
  locking = true;
  try {
    const session = state.session;
    await persistChain.catch(() => {});
    if (session !== state.session) return;

    let lostChanges = false;
    if (state.storageError) {
      const result = await persistData();
      if (session !== state.session) return;
      if (!result.ok) {
        if (!force) {
          toast('Could not save your latest changes. Export a backup or free storage before locking.', 'error');
          return;
        }
        lostChanges = true;
      }
    }

    cancelAutoBackup();
    clearSensitiveClipboard();
    closeAllOverlays();

    // Invalidate any in-flight async work and drop the in-memory Google session.
    state.session += 1;
    state.drive.busy = false;
    state.drive.conflict = null;
    state.drive.lastError = null;
    state.drive.lastBackupAt = '';
    if (state.drive.backup) {
      state.drive.backup.invalidateSession();
      state.drive.backup = null;
    }
    if (state.vaultKey) wipeBytes(state.vaultKey);
    state.vaultKey = null;
    state.data = null;
    state.screen = 'unlock';
    state.unlockReason = reason === 'inactivity' ? 'inactivity' : 'manual';
    state.authTab = 'unlock';
    state.pendingAuthError = '';
    state.search = '';
    state.view = 'all';
    state.service = null;
    state.sort = 'recent';
    state.storageError = null;
    document.body.classList.remove('modal-open');
    renderApp();
    if (lostChanges) {
      toast('Locked. Some recent changes could not be saved to this browser.', 'error');
    }
  } finally {
    locking = false;
  }
}

function markActivity() {
  if (state.screen === 'vault') lastActivity = Date.now();
}

function startIdleWatcher() {
  for (const eventName of ['pointerdown', 'keydown', 'wheel', 'touchstart', 'input']) {
    document.addEventListener(eventName, markActivity, { passive: true });
  }
  document.addEventListener('visibilitychange', () => {
    if (state.screen !== 'vault' || document.visibilityState !== 'visible') return;
    const limit = state.prefs.autoLockMinutes * 60000;
    if (limit > 0 && Date.now() - lastActivity >= limit) lockVault('inactivity', { force: true });
  });
  window.setInterval(() => {
    if (state.screen !== 'vault' || document.visibilityState !== 'visible') return;
    const limit = state.prefs.autoLockMinutes * 60000;
    if (limit > 0 && Date.now() - lastActivity >= limit) lockVault('inactivity', { force: true });
  }, 5000);
}

/* ==========================================================================
   Settings interactions
   ========================================================================== */

function togglePasswordVisibility(button) {
  const input = document.getElementById(button.dataset.target || '');
  if (!(input instanceof HTMLInputElement)) return;
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  button.innerHTML = icon(show ? 'eye-off' : 'eye', 18);
  button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  button.title = show ? 'Hide password' : 'Show password';
  input.focus({ preventScroll: true });
  try {
    input.setSelectionRange(input.value.length, input.value.length);
  } catch {
    // Ignore inputs that do not support selection ranges.
  }
}

/* ==========================================================================
   Global event handling
   ========================================================================== */

async function handleAction(actionEl, event) {
  const action = actionEl.dataset.action;
  const data = actionEl.dataset;
  switch (action) {
    /* Auth */
    case 'auth-tab': {
      state.authTab = data.tab === 'restore' ? 'restore' : 'create';
      state.pendingAuthError = '';
      renderAuth();
      queueMicrotask(() => focusEl(`.auth-tab[data-tab="${state.authTab}"]`));
      break;
    }
    case 'auth-show-restore':
      state.authTab = 'restore';
      state.pendingAuthError = '';
      renderAuth();
      queueMicrotask(() => focusEl('[data-action="pick-backup-file"]'));
      break;
    case 'auth-show-unlock':
      state.authTab = 'unlock';
      state.pendingAuthError = '';
      renderAuth();
      break;
    case 'toggle-password':
      togglePasswordVisibility(actionEl);
      break;
    case 'pick-backup-file':
    case 'restore-file':
      fileInput.value = '';
      fileInput.click();
      break;
    case 'auth-drive-restore':
      await handleAuthDriveRestore(actionEl);
      break;

    /* Navigation + items */
    case 'go-view':
      setView(data.view || 'all');
      break;
    case 'go-settings':
    case 'open-drive-settings':
      setView('settings');
      break;
    case 'open-sidebar':
      openSidebar();
      break;
    case 'close-sidebar':
      closeSidebar();
      break;
    case 'new-item':
      openTypeChooser();
      break;
    case 'select-add-type':
      if (data.type && ITEM_TYPES[data.type]) openEditor(data.type);
      break;
    case 'open-service':
      openService(data.service || '');
      break;
    case 'close-service':
      closeService();
      break;
    case 'add-service-account':
      if (data.service) openEditor('login', null, { service: data.service });
      break;
    case 'remove-account':
      await deleteItemFlow(data.id);
      break;
    case 'clear-search': {
      state.search = '';
      const input = document.getElementById('search-input');
      if (input) input.value = '';
      renderView();
      if (ITEM_VIEWS.includes(state.view)) focusEl('#search-input');
      break;
    }
    case 'open-item':
      openDetail(data.id);
      break;
    case 'toggle-fav':
      toggleFavoriteFlow(data.id);
      break;
    case 'lock-vault':
      await lockVault('manual');
      break;

    /* Settings + Drive */
    case 'save-drive-client':
      saveDriveClientFromSettings();
      break;
    case 'drive-connect':
      await handleDriveConnectAction();
      break;
    case 'drive-backup':
    case 'retry-backup':
      await performDriveBackup({ silent: false });
      break;
    case 'drive-restore':
      await startDriveRestoreFlow();
      break;
    case 'drive-disconnect':
      await handleDriveDisconnectAction();
      break;
    case 'review-conflict':
      openConflictModal();
      break;
    case 'conflict-restore':
      await handleConflictRestoreAction(actionEl);
      break;
    case 'conflict-overwrite':
      await handleConflictOverwriteAction();
      break;
    case 'retry-save':
      await retryPendingSave();
      break;
    case 'dismiss-drive-error':
      state.drive.lastError = null;
      refreshDriveUi();
      break;
    case 'export-backup':
      await exportEncryptedBackup();
      break;
    case 'copy-origin':
      await copyText(window.location.origin, { label: `Copied ${window.location.origin}` });
      break;
    case 'open-change-password':
      openChangePasswordModal();
      break;

    /* Modals */
    case 'close-modal':
      closeModal();
      break;
    case 'confirm-accept':
      finishConfirm(true);
      break;
    case 'confirm-cancel':
      finishConfirm(false);
      break;
    case 'choose-type':
      if (data.type && ITEM_TYPES[data.type]) {
        openEditor(data.type, null, { keepReturnFocus: true });
      }
      break;
    case 'editor-toggle-reveal':
      handleEditorToggleReveal(data.field);
      break;
    case 'detail-toggle-reveal':
      toggleDetailReveal(data.key);
      break;
    case 'detail-copy':
      copyDetailField(data.key);
      break;
    case 'detail-edit': {
      const item = findItem(state.data, data.id);
      if (item) openEditor(item.type, item.id, { keepReturnFocus: true });
      break;
    }
    case 'detail-delete':
      await deleteItemFlow(data.id);
      break;
    default:
      break;
  }
}

function isElement(node) {
  return node instanceof Element;
}

document.addEventListener('click', (event) => {
  const target = event.target;
  if (!isElement(target)) return;
  if (target.matches('[data-confirm-backdrop]')) {
    finishConfirm(false);
    return;
  }
  if (target.matches('[data-modal-backdrop]')) {
    closeModal();
    return;
  }
  const actionEl = target.closest('[data-action]');
  if (!actionEl) return;
  if (actionEl.disabled || actionEl.getAttribute('aria-disabled') === 'true') return;
  if (actionEl.tagName === 'A') event.preventDefault();
  handleAction(actionEl, event).catch((error) => {
    console.error('VaultKeys action failed:', error?.code || error?.name || 'unknown error');
    toast('Something went wrong. Please try again.', 'error');
  });
});

document.addEventListener('submit', (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const kind = form.dataset.form;
  if (!kind) return;
  event.preventDefault();
  const run = async () => {
    if (kind === 'create-vault') await handleCreateSubmit(form, form.querySelector('button[type="submit"]'));
    else if (kind === 'unlock-vault') await handleUnlockSubmit(form, form.querySelector('button[type="submit"]'));
    else if (kind === 'editor') await submitEditorForm(form);
    else if (kind === 'restore-password') await submitRestorePassword(form);
    else if (kind === 'change-password') await submitChangePassword(form);
  };
  run().catch((error) => {
    console.error('VaultKeys form failed:', error?.code || error?.name || 'unknown error');
    toast('Something went wrong. Please try again.', 'error');
  });
});

document.addEventListener('input', (event) => {
  const target = event.target;
  if (!isElement(target)) return;
  if (target.id === 'search-input') {
    state.search = target.value;
    const clearBtn = vaultRoot.querySelector('.search-clear');
    if (clearBtn) clearBtn.hidden = !state.search;
    if (state.screen === 'vault') renderView();
    return;
  }
  if (target.id === 'create-password' || target.id === 'create-confirm') {
    updateCreateStrengthDom(target.form);
    return;
  }
  if (target.id === 'change-new-password' || target.id === 'change-confirm-password') {
    updateChangeStrengthDom();
    return;
  }
  if (target.matches('[data-editor-field]')) {
    handleEditorFieldInput(target);
  }
});

document.addEventListener('change', (event) => {
  const target = event.target;
  if (!isElement(target)) return;
  if (target.id === 'backup-file-input') {
    handleBackupFileChange(event).catch(() => {});
    return;
  }
  if (target.matches('[data-editor-field]')) {
    handleEditorFieldInput(target);
    return;
  }
  if (target.matches('[data-change="sort"]')) {
    if (['recent', 'name', 'created'].includes(target.value)) {
      state.sort = target.value;
      renderView();
      const select = document.getElementById('sort-select');
      if (select) select.focus({ preventScroll: true });
    }
    return;
  }
  if (target.id === 'setting-autolock') {
    const value = Number(target.value);
    if (AUTO_LOCK_OPTIONS.includes(value)) {
      state.prefs.autoLockMinutes = value;
      savePrefs(state.prefs);
      lastActivity = Date.now();
      if (value > 0) toast(`Auto-lock set to ${value} minute${value === 1 ? '' : 's'}.`, 'success');
      else toast('Auto-lock disabled. Lock the vault manually whenever you step away.', 'info');
    }
    return;
  }
  if (target.id === 'setting-clipboard') {
    const value = Number(target.value);
    if (CLIPBOARD_OPTIONS.includes(value)) {
      state.prefs.clipboardClearSeconds = value;
      savePrefs(state.prefs);
      if (value > 0) toast(`Copied secrets will be cleared after ${value} seconds.`, 'success');
      else toast('Clipboard auto-clear disabled. Clear the clipboard yourself after pasting.', 'info');
    }
    return;
  }
  if (target.id === 'drive-auto-backup') {
    state.prefs.drive.autoBackup = Boolean(target.checked);
    savePrefs(state.prefs);
    if (!state.prefs.drive.autoBackup) cancelAutoBackup();
    refreshDriveUi();
    if (state.prefs.drive.autoBackup && driveConnected()) scheduleAutoBackup();
    toast(state.prefs.drive.autoBackup ? 'Auto-backup enabled.' : 'Auto-backup disabled.', 'info');
  }
});

document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape') {
    if (state.confirm) {
      event.preventDefault();
      finishConfirm(false);
      return;
    }
    if (state.modal) {
      event.preventDefault();
      closeModal();
      return;
    }
    const sidebar = document.getElementById('sidebar');
    if (state.screen === 'vault' && sidebar?.classList.contains('is-open')) {
      closeSidebar();
      vaultRoot.querySelector('[data-action="open-sidebar"]')?.focus();
      return;
    }
    const active = document.activeElement;
    if (active?.id === 'search-input' && state.search) {
      state.search = '';
      active.value = '';
      renderView();
      active.focus();
    }
    return;
  }

  if (event.key === 'Tab') {
    let container = null;
    if (state.confirm) container = confirmRoot.querySelector('.modal');
    else if (state.modal) container = modalRoot.querySelector('.modal');
    if (!container) return;
    const focusable = getFocusable(container);
    if (focusable.length === 0) {
      event.preventDefault();
      container.focus({ preventScroll: true });
      return;
    }
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const active = document.activeElement;
    if (!container.contains(active)) {
      event.preventDefault();
      first.focus();
    } else if (event.shiftKey && active === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && active === last) {
      event.preventDefault();
      first.focus();
    }
    return;
  }

  if (event.key === '/' && state.screen === 'vault' && !state.modal && !state.confirm) {
    const target = event.target;
    const typing =
      target instanceof HTMLElement &&
      (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable);
    if (typing) return;
    event.preventDefault();
    if (!ITEM_VIEWS.includes(state.view)) setView('all', { focus: false });
    focusEl('#search-input');
  }
});

window.addEventListener('pagehide', () => {
  cancelAutoBackup();
  clearSensitiveClipboard();
  if (state.vaultKey) wipeBytes(state.vaultKey);
});

window.addEventListener('pageshow', (event) => {
  if (event.persisted) window.location.reload();
});

/* ==========================================================================
   Boot
   ========================================================================== */

function registerServiceWorker() {
  if (!('serviceWorker' in navigator) || !window.isSecureContext) return;
  const register = () => {
    navigator.serviceWorker.register('./sw.js').catch(() => {
      // The app works fine without offline caching (for example on a LAN
      // address that browsers do not treat as a secure context).
    });
  };
  if (document.readyState === 'complete') register();
  else window.addEventListener('load', register, { once: true });
}

async function init() {
  if (!window.isSecureContext || !globalThis.crypto?.subtle) {
    renderFatal(
      'A secure connection is required',
      'VaultKeys performs all encryption inside your browser using the Web Crypto API. Browsers only allow that on HTTPS or on localhost.',
      [
        'Open the app at <code>http://localhost:8080</code> on this computer (run <code>python scripts/serve.py</code>).',
        'To use it on a phone, host the folder over HTTPS (for example GitHub Pages, Netlify, or Cloudflare Pages) instead of a plain <code>http://</code> LAN address.',
      ],
    );
    return;
  }
  if (typeof globalThis.hashwasm?.argon2id !== 'function') {
    renderFatal(
      'Encryption library did not load',
      'VaultKeys needs its bundled Argon2id library before it can open any vault.',
      [
        'Make sure <code>vendor/argon2.umd.min.js</code> was uploaded with the rest of the app and is not blocked by a content blocker.',
        'Reload the page. If the problem persists, re-download the app files.',
      ],
    );
    return;
  }
  if (!storageAvailable()) {
    renderFatal(
      'Local storage is unavailable',
      'VaultKeys stores only the encrypted vault envelope in this browser. It cannot open or create a vault while site storage is blocked.',
      [
        'Allow cookies and site data for this address, or leave private browsing mode.',
        'If you are using a browser extension that blocks storage, disable it for this site and reload.',
      ],
    );
    return;
  }

  try {
    const envelope = loadStoredEnvelope();
    if (envelope) {
      try {
        validateEnvelope(envelope);
        state.envelope = envelope;
        state.screen = 'unlock';
        state.authTab = 'unlock';
      } catch {
        state.envelope = null;
        state.localCorrupt = true;
        state.screen = 'welcome';
        state.authTab = 'restore';
        state.pendingAuthError =
          'The vault saved in this browser is unreadable or uses an unsupported format. Restore an encrypted backup, or create a new vault.';
      }
    } else {
      state.screen = 'welcome';
      state.authTab = 'create';
    }
  } catch (error) {
    state.envelope = null;
    state.localCorrupt = true;
    state.screen = 'welcome';
    state.authTab = 'restore';
    state.pendingAuthError = error?.message || 'The vault saved in this browser is unreadable. Restore an encrypted backup.';
  }

  renderApp();
  startIdleWatcher();
  registerServiceWorker();
}

init().catch((error) => {
  console.error('VaultKeys failed to start:', error?.name || 'error');
  if (bootScreen) bootScreen.hidden = true;
  document.body.dataset.screen = 'fatal';
  if (authRoot) {
    authRoot.hidden = false;
    authRoot.innerHTML = `<main class="fatal-card" role="alert"><div class="fatal-icon">${icon('alert-triangle', 26)}</div><h1>VaultKeys could not start</h1><p>Something unexpected happened while opening the app. Reload the page to try again. Your encrypted vault in this browser has not been changed.</p></main>`;
  }
});
