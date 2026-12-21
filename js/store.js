/**
 * Local persistence for the encrypted vault envelope and non-sensitive app
 * preferences. Only ciphertext is ever stored; keys and master passwords live
 * in memory while the vault is unlocked and disappear on lock/reload.
 */

export const ENVELOPE_KEY = 'ciphernest.envelope.v1';
export const PREFS_KEY = 'ciphernest.prefs.v1';

export class StorageError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'StorageError';
    this.code = code;
  }
}

export const AUTO_LOCK_OPTIONS = Object.freeze([1, 5, 15, 30, 60, 0]);
export const CLIPBOARD_OPTIONS = Object.freeze([10, 20, 30, 60, 0]);

export function defaultPrefs() {
  return {
    version: 1,
    autoLockMinutes: 5,
    clipboardClearSeconds: 30,
    drive: {
      clientId: '',
      autoBackup: true,
      fileId: '',
      lastRemoteModifiedTime: '',
      lastSyncedUpdatedAt: '',
    },
  };
}

export function normalizePrefs(raw) {
  const prefs = defaultPrefs();
  if (!raw || typeof raw !== 'object') return prefs;
  if (AUTO_LOCK_OPTIONS.includes(raw.autoLockMinutes)) prefs.autoLockMinutes = raw.autoLockMinutes;
  if (CLIPBOARD_OPTIONS.includes(raw.clipboardClearSeconds)) {
    prefs.clipboardClearSeconds = raw.clipboardClearSeconds;
  }
  if (raw.drive && typeof raw.drive === 'object') {
    const drive = raw.drive;
    if (typeof drive.clientId === 'string') prefs.drive.clientId = drive.clientId.trim().slice(0, 300);
    if (typeof drive.autoBackup === 'boolean') prefs.drive.autoBackup = drive.autoBackup;
    if (typeof drive.fileId === 'string') prefs.drive.fileId = drive.fileId.slice(0, 200);
    if (typeof drive.lastRemoteModifiedTime === 'string') {
      prefs.drive.lastRemoteModifiedTime = drive.lastRemoteModifiedTime;
    }
    if (typeof drive.lastSyncedUpdatedAt === 'string') {
      prefs.drive.lastSyncedUpdatedAt = drive.lastSyncedUpdatedAt;
    }
  }
  return prefs;
}

export function storageAvailable() {
  try {
    const testKey = '__ciphernest_test__';
    globalThis.localStorage.setItem(testKey, '1');
    globalThis.localStorage.removeItem(testKey);
    return true;
  } catch {
    return false;
  }
}

/** @returns {object|null} parsed envelope, or null when no vault exists yet */
export function loadStoredEnvelope() {
  let raw;
  try {
    raw = globalThis.localStorage.getItem(ENVELOPE_KEY);
  } catch {
    throw new StorageError('UNAVAILABLE', 'Local storage is blocked or unavailable in this browser.');
  }
  if (raw === null) return null;
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('bad');
    return parsed;
  } catch {
    throw new StorageError(
      'CORRUPTED',
      'The vault saved in this browser is unreadable. Restore an encrypted backup to continue.',
    );
  }
}

export function saveStoredEnvelope(envelope) {
  try {
    globalThis.localStorage.setItem(ENVELOPE_KEY, JSON.stringify(envelope));
  } catch (error) {
    const quota =
      error?.name === 'QuotaExceededError' ||
      error?.name === 'NS_ERROR_DOM_QUOTA_REACHED' ||
      error?.code === 22 ||
      error?.code === 1014;
    throw new StorageError(
      quota ? 'QUOTA' : 'UNAVAILABLE',
      quota
        ? 'This browser is out of local storage space. Export a backup and remove large notes to continue.'
        : 'Could not save to this browser’s storage. Private browsing or blocked site data may be preventing it.',
    );
  }
}

export function clearStoredEnvelope() {
  try {
    globalThis.localStorage.removeItem(ENVELOPE_KEY);
  } catch {
    // Ignore: nothing else we can do if storage is blocked.
  }
}

export function loadPrefs() {
  try {
    const raw = globalThis.localStorage.getItem(PREFS_KEY);
    if (!raw) return defaultPrefs();
    return normalizePrefs(JSON.parse(raw));
  } catch {
    return defaultPrefs();
  }
}

export function savePrefs(prefs) {
  try {
    globalThis.localStorage.setItem(PREFS_KEY, JSON.stringify(prefs));
    return true;
  } catch {
    return false;
  }
}
