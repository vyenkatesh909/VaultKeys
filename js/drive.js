/**
 * Google Drive backup transport.
 *
 * Only the hidden "app data folder" is used (drive.appdata scope): VaultKeys
 * can only see and manage files it created itself, never the rest of Drive.
 * Everything uploaded is already encrypted on this device; Google only ever
 * stores the encrypted envelope.
 */

export const DRIVE_SCOPE = 'https://www.googleapis.com/auth/drive.appdata';
export const BACKUP_FILENAME = 'ciphernest-backup.json';
export const GIS_SCRIPT_URL = 'https://accounts.google.com/gsi/client';
const DRIVE_API = 'https://www.googleapis.com/drive/v3/files';
const DRIVE_UPLOAD_API = 'https://www.googleapis.com/upload/drive/v3/files';
const GOOGLE_REVOKE_URL = 'https://oauth2.googleapis.com/revoke';

export class DriveError extends Error {
  constructor(code, message, status = 0) {
    super(message);
    this.name = 'DriveError';
    this.code = code;
    this.status = status;
  }
}

let gisLoadPromise = null;

/**
 * Lazily load Google Identity Services. Resolves with window.google.
 * Nothing is requested from Google until this is called (i.e. until you use
 * the Drive backup feature).
 */
export function loadGoogleIdentity() {
  if (globalThis.google?.accounts?.oauth2) return Promise.resolve(globalThis.google);
  if (gisLoadPromise) return gisLoadPromise;

  gisLoadPromise = new Promise((resolve, reject) => {
    const existing = document.querySelector('script[data-ciphernest-gis]');
    const script = existing || document.createElement('script');
    let settled = false;
    const finish = (fn, value) => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      fn(value);
    };
    const timer = window.setTimeout(() => {
      if (!settled) script.remove();
      finish(reject, new DriveError('GIS_TIMEOUT', 'Google sign-in took too long to load. Check your connection and try again.'));
    }, 15000);

    script.addEventListener('load', () => {
      if (globalThis.google?.accounts?.oauth2) finish(resolve, globalThis.google);
      else finish(reject, new DriveError('GIS_UNAVAILABLE', 'Google sign-in loaded but is unavailable in this browser.'));
    });
    script.addEventListener('error', () => {
      script.remove();
      gisLoadPromise = null;
      finish(reject, new DriveError('GIS_BLOCKED', 'Could not load Google sign-in. Check your connection, content blockers, or privacy extensions.'));
    });
    if (!existing) {
      script.src = GIS_SCRIPT_URL;
      script.async = true;
      script.defer = true;
      script.dataset.ciphernestGis = 'true';
      script.referrerPolicy = 'no-referrer';
      document.head.appendChild(script);
    }
  });
  return gisLoadPromise;
}

function getFetch(fetchImpl) {
  const fn = fetchImpl || globalThis.fetch?.bind(globalThis);
  if (!fn) throw new DriveError('NO_FETCH', 'Network requests are unavailable in this browser.');
  return fn;
}

async function parseGoogleError(response) {
  try {
    const body = await response.json();
    return body?.error?.message || body?.error_description || '';
  } catch {
    return '';
  }
}

async function driveRequest(token, url, options, fetchImpl) {
  if (!token) throw new DriveError('SESSION_EXPIRED', 'Connect Google Drive to continue.');
  const fetcher = getFetch(fetchImpl);
  let response;
  try {
    response = await fetcher(url, {
      ...options,
      headers: { ...(options?.headers || {}), Authorization: `Bearer ${token}` },
      cache: 'no-store',
    });
  } catch {
    throw new DriveError('NETWORK', 'Could not reach Google Drive. Check your internet connection and try again.');
  }
  if (response.status === 401) {
    throw new DriveError('SESSION_EXPIRED', 'Your Google Drive session has expired. Reconnect to continue.', 401);
  }
  if (!response.ok) {
    const detail = await parseGoogleError(response);
    if (response.status === 404) {
      throw new DriveError('FILE_NOT_FOUND', 'The Drive backup file could not be found.', 404);
    }
    if (response.status === 403) {
      throw new DriveError(
        'ACCESS_DENIED',
        detail
          ? `Google Drive refused the request: ${detail}`
          : 'Google Drive refused the request. Check that the Drive API is enabled and this account has access.',
        403,
      );
    }
    if (response.status === 429) {
      throw new DriveError('RATE_LIMITED', 'Google Drive is rate-limiting backups. Try again in a minute.', 429);
    }
    throw new DriveError(
      'API_ERROR',
      detail ? `Google Drive error: ${detail}` : `Google Drive request failed (HTTP ${response.status}).`,
      response.status,
    );
  }
  return response;
}

/** List VaultKeys backups in the app data folder (newest first). */
export async function driveListBackups(accessToken, fetchImpl) {
  const params = new URLSearchParams({
    spaces: 'appDataFolder',
    q: `name = '${BACKUP_FILENAME}' and trashed = false`,
    fields: 'files(id,name,modifiedTime,size,md5Checksum)',
    orderBy: 'modifiedTime desc',
    pageSize: '20',
  });
  const response = await driveRequest(accessToken, `${DRIVE_API}?${params.toString()}`, { method: 'GET' }, fetchImpl);
  let data;
  try {
    data = await response.json();
  } catch {
    throw new DriveError('BAD_RESPONSE', 'Google Drive returned an unreadable response.');
  }
  const files = Array.isArray(data.files) ? data.files : [];
  return files
    .filter((file) => file && typeof file.id === 'string')
    .sort((a, b) => Date.parse(b.modifiedTime || 0) - Date.parse(a.modifiedTime || 0));
}

export async function driveFindBackup(accessToken, fetchImpl) {
  const files = await driveListBackups(accessToken, fetchImpl);
  return files[0] || null;
}

/**
 * Upload (or overwrite) the encrypted backup. If fileId is provided the file is
 * updated in place; otherwise a new file is created in appDataFolder.
 * @returns {Promise<{id: string, name: string, modifiedTime: string, size?: string}>}
 */
export async function driveUploadBackup(accessToken, envelopeJson, fileId, fetchImpl) {
  const fetcher = getFetch(fetchImpl);
  if (typeof envelopeJson !== 'string') {
    throw new DriveError('INVALID_BACKUP', 'Backup payload must be serialized JSON.');
  }
  let targetId = fileId || null;

  if (!targetId) {
    const createResponse = await driveRequest(
      accessToken,
      `${DRIVE_API}?fields=id,name,modifiedTime,size`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json; charset=UTF-8' },
        body: JSON.stringify({
          name: BACKUP_FILENAME,
          parents: ['appDataFolder'],
          appProperties: { app: 'ciphernest', format: 'ciphernest-vault-v1' },
        }),
      },
      fetchImpl,
    );
    let created;
    try {
      created = await createResponse.json();
    } catch {
      throw new DriveError('BAD_RESPONSE', 'Google Drive did not return the new file details.');
    }
    if (!created?.id) throw new DriveError('BAD_RESPONSE', 'Google Drive did not return a file ID.');
    targetId = created.id;
  }

  const uploadResponse = await driveRequest(
    accessToken,
    `${DRIVE_UPLOAD_API}/${encodeURIComponent(targetId)}?uploadType=media&fields=id,name,modifiedTime,size`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json; charset=UTF-8' },
      body: envelopeJson,
    },
    fetchImpl,
  );
  let uploaded;
  try {
    uploaded = await uploadResponse.json();
  } catch {
    throw new DriveError('BAD_RESPONSE', 'Google Drive did not return the uploaded file details.');
  }
  if (!uploaded?.id || !uploaded?.modifiedTime) {
    throw new DriveError('BAD_RESPONSE', 'Google Drive did not confirm the backup was saved.');
  }
  return uploaded;
}

/** Download and parse the encrypted envelope JSON. */
export async function driveDownloadBackup(accessToken, fileId, fetchImpl) {
  const response = await driveRequest(
    accessToken,
    `${DRIVE_API}/${encodeURIComponent(fileId)}?alt=media`,
    { method: 'GET' },
    fetchImpl,
  );
  const text = await response.text();
  let envelope;
  try {
    envelope = JSON.parse(text);
  } catch {
    throw new DriveError('INVALID_BACKUP', 'The Drive backup is not valid JSON. It may be damaged.');
  }
  return envelope;
}

/** Best-effort revocation of the current access token. */
export async function driveRevokeToken(accessToken, fetchImpl) {
  if (!accessToken) return;
  try {
    const fetcher = getFetch(fetchImpl);
    await fetcher(GOOGLE_REVOKE_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: `token=${encodeURIComponent(accessToken)}`,
    });
  } catch {
    // Signing out locally still succeeds even if revocation cannot be reached.
  }
}

function oauthErrorMessage(error) {
  const type = error?.type || error?.error || '';
  if (type === 'popup_closed') return 'Google sign-in was closed before finishing.';
  if (type === 'popup_failed_to_open') return 'The Google sign-in pop-up was blocked. Allow pop-ups for this site and try again.';
  if (type === 'access_denied') return 'Google Drive access was denied. VaultKeys needs permission to manage its own backup file.';
  if (type === 'interaction_required') return 'Google needs you to sign in again.';
  return 'Google sign-in was not completed. Check your Client ID, authorized origin, and pop-up settings.';
}

/**
 * Stateful Drive session. Access tokens live in memory only and expire with
 * the tab; nothing about your Google session is stored on disk.
 */
export class GoogleDriveBackup {
  constructor(clientId, options = {}) {
    this.clientId = String(clientId || '').trim();
    this.fetchImpl = options.fetchImpl || null;
    this.gisLoader = options.gisLoader || loadGoogleIdentity;
    this.accessToken = null;
    this.expiresAt = 0;
    this.accountHint = '';
  }

  get configured() {
    return this.clientId.length > 0;
  }

  isConnected() {
    return Boolean(this.accessToken) && Date.now() < this.expiresAt;
  }

  invalidateSession() {
    this.accessToken = null;
    this.expiresAt = 0;
  }

  /**
   * Request a Drive access token through Google Identity Services. Must be
   * called from a click/user gesture. Opens Google's pop-up/consent window.
   */
  async connect() {
    if (!this.configured) {
      throw new DriveError(
        'NOT_CONFIGURED',
        'Add a Google OAuth Client ID in Settings before connecting Drive.',
      );
    }
    this.invalidateSession();
    let gis;
    try {
      gis = await this.gisLoader();
    } catch (error) {
      if (error instanceof DriveError) throw error;
      throw new DriveError('GIS_BLOCKED', 'Could not load Google sign-in.');
    }
    if (!gis?.accounts?.oauth2?.initTokenClient) {
      throw new DriveError('GIS_UNAVAILABLE', 'Google sign-in is unavailable in this browser.');
    }

    return new Promise((resolve, reject) => {
      let finished = false;
      const fail = (error) => {
        if (finished) return;
        finished = true;
        reject(error);
      };
      const succeed = (value) => {
        if (finished) return;
        finished = true;
        resolve(value);
      };

      let client;
      try {
        client = gis.accounts.oauth2.initTokenClient({
          client_id: this.clientId,
          scope: DRIVE_SCOPE,
          callback: (response) => {
            if (response?.error) {
              fail(new DriveError(response.error === 'access_denied' ? 'ACCESS_DENIED' : 'AUTH_FAILED', oauthErrorMessage(response)));
              return;
            }
            if (!response?.access_token) {
              fail(new DriveError('AUTH_FAILED', 'Google sign-in did not return an access token.'));
              return;
            }
            const lifetimeSeconds = Math.max(60, Number(response.expires_in) || 3600);
            this.accessToken = response.access_token;
            // Refresh a minute early so in-flight backups don't fail at the edge.
            this.expiresAt = Date.now() + (lifetimeSeconds - 60) * 1000;
            succeed({ expiresAt: this.expiresAt });
          },
          error_callback: (error) => {
            fail(new DriveError(error?.type === 'access_denied' ? 'ACCESS_DENIED' : 'AUTH_FAILED', oauthErrorMessage(error)));
          },
        });
      } catch {
        fail(new DriveError('CONFIG_ERROR', 'Google rejected the sign-in configuration. Check the Client ID and authorized JavaScript origin.'));
        return;
      }
      try {
        // No forced prompt: Google remembers prior consent but still asks you
        // to choose an account when needed.
        client.requestAccessToken();
      } catch {
        fail(new DriveError('AUTH_FAILED', 'Could not open the Google sign-in window. Allow pop-ups and try again.'));
      }
    });
  }

  async #withSession(operation) {
    if (!this.isConnected()) {
      this.invalidateSession();
      throw new DriveError('SESSION_EXPIRED', 'Connect Google Drive to continue.');
    }
    try {
      return await operation(this.accessToken);
    } catch (error) {
      if (error instanceof DriveError && error.code === 'SESSION_EXPIRED') this.invalidateSession();
      throw error;
    }
  }

  findBackup() {
    return this.#withSession((token) => driveFindBackup(token, this.fetchImpl));
  }

  uploadBackup(envelopeJson, fileId = null) {
    return this.#withSession((token) => driveUploadBackup(token, envelopeJson, fileId, this.fetchImpl));
  }

  downloadBackup(fileId) {
    return this.#withSession((token) => driveDownloadBackup(token, fileId, this.fetchImpl));
  }

  async disconnect() {
    const token = this.accessToken;
    this.invalidateSession();
    await driveRevokeToken(token, this.fetchImpl);
  }
}
