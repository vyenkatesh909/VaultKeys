/**
 * VaultKeys cryptography.
 *
 * Design:
 *  - A random 256-bit "vault key" encrypts the vault payload with AES-256-GCM.
 *  - A "master key" is derived from the master password with Argon2id and only
 *    wraps (encrypts) the vault key.
 *  - The envelope therefore contains no plaintext secrets. Changing the master
 *    password only re-wraps the vault key.
 *
 * Envelope shape (all binary values are base64):
 * {
 *   format: "ciphernest-vault", version: 1, updatedAt: ISO string,
 *   kdf: { algorithm: "argon2id", salt, memorySize, iterations, parallelism, hashLength },
 *   wrappedKey: { iv, ciphertext },
 *   payload: { iv, ciphertext }
 * }
 */

export const ENVELOPE_FORMAT = 'ciphernest-vault';
export const ENVELOPE_VERSION = 1;
export const KEY_BYTES = 32;

export const KDF_DEFAULTS = Object.freeze({
  algorithm: 'argon2id',
  memorySize: 65536, // KiB = 64 MiB
  iterations: 3,
  parallelism: 1,
  hashLength: 32,
});

const KDF_LIMITS = Object.freeze({
  memorySize: { min: 8192, max: 262144 },
  iterations: { min: 2, max: 10 },
  parallelism: { min: 1, max: 4 },
  hashLength: { exact: 32 },
  saltBytes: { min: 16, max: 64 },
});

const KEY_WRAP_AAD = 'ciphernest:key-wrap:v1';
const PAYLOAD_AAD = 'ciphernest:vault:v1';
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

export class VaultCryptoError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'VaultCryptoError';
    this.code = code;
  }
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export function randomBytes(length) {
  if (!Number.isInteger(length) || length <= 0) {
    throw new VaultCryptoError('BAD_LENGTH', 'Invalid random byte length.');
  }
  const out = new Uint8Array(length);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function bytesToBase64(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < view.length; i += chunk) {
    binary += String.fromCharCode.apply(null, view.subarray(i, i + chunk));
  }
  return btoa(binary);
}

export function base64ToBytes(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Expected base64 data.');
  }
  let binary;
  try {
    binary = atob(value);
  } catch {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Malformed base64 data.');
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export function constantTimeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) diff |= a[i] ^ b[i];
  return diff === 0;
}

function requirePrimitives() {
  if (!globalThis.crypto?.subtle) {
    throw new VaultCryptoError(
      'NO_WEBCRYPTO',
      'Secure browser cryptography is unavailable. Open VaultKeys over HTTPS or on localhost.',
    );
  }
  if (!globalThis.hashwasm?.argon2id) {
    throw new VaultCryptoError('NO_KDF', 'The Argon2id module did not load.');
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function assertIntInRange(value, limits, label) {
  if (!Number.isInteger(value) || value < limits.min || value > limits.max) {
    throw new VaultCryptoError('INVALID_ENVELOPE', `Invalid KDF parameter: ${label}.`);
  }
}

/**
 * Validate the public envelope structure and KDF bounds before doing any
 * expensive work. Throws VaultCryptoError on anything suspicious.
 */
export function validateEnvelope(envelope) {
  if (!isPlainObject(envelope)) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'This is not a VaultKeys backup file.');
  }
  if (envelope.format !== ENVELOPE_FORMAT || envelope.version !== ENVELOPE_VERSION) {
    throw new VaultCryptoError(
      'UNSUPPORTED_ENVELOPE',
      'Unsupported vault format or version. This app may need an update.',
    );
  }
  if (typeof envelope.updatedAt !== 'string' || Number.isNaN(Date.parse(envelope.updatedAt))) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'The vault timestamp is invalid.');
  }

  const { kdf, wrappedKey, payload } = envelope;
  if (!isPlainObject(kdf) || kdf.algorithm !== 'argon2id') {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Unsupported key derivation method.');
  }
  assertIntInRange(kdf.memorySize, KDF_LIMITS.memorySize, 'memorySize');
  assertIntInRange(kdf.iterations, KDF_LIMITS.iterations, 'iterations');
  assertIntInRange(kdf.parallelism, KDF_LIMITS.parallelism, 'parallelism');
  if (kdf.hashLength !== KDF_LIMITS.hashLength.exact) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid KDF output length.');
  }
  const salt = base64ToBytes(kdf.salt);
  if (salt.length < KDF_LIMITS.saltBytes.min || salt.length > KDF_LIMITS.saltBytes.max) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid KDF salt length.');
  }

  for (const [label, box, minCipherBytes] of [
    ['wrapped key', wrappedKey, KEY_BYTES + GCM_TAG_BYTES],
    ['payload', payload, GCM_TAG_BYTES + 2],
  ]) {
    if (!isPlainObject(box)) {
      throw new VaultCryptoError('INVALID_ENVELOPE', `Missing encrypted ${label}.`);
    }
    const iv = base64ToBytes(box.iv);
    if (iv.length !== GCM_IV_BYTES) {
      throw new VaultCryptoError('INVALID_ENVELOPE', `Invalid ${label} IV.`);
    }
    const ciphertext = base64ToBytes(box.ciphertext);
    if (ciphertext.length < minCipherBytes) {
      throw new VaultCryptoError('INVALID_ENVELOPE', `The encrypted ${label} is too short.`);
    }
    if (label === 'wrapped key' && ciphertext.length !== minCipherBytes) {
      throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid wrapped vault key length.');
    }
  }
  return true;
}

/**
 * Derive an AES-GCM master key from a password with Argon2id.
 * Returns a non-extractable CryptoKey.
 */
export async function deriveMasterKey(password, salt, kdf = KDF_DEFAULTS) {
  requirePrimitives();
  if (typeof password !== 'string' || password.length === 0) {
    throw new VaultCryptoError('EMPTY_PASSWORD', 'Enter your master password.');
  }
  if (!(salt instanceof Uint8Array)) {
    throw new VaultCryptoError('INVALID_ENVELOPE', 'Invalid KDF salt.');
  }
  const raw = await globalThis.hashwasm.argon2id({
    password: textEncoder.encode(password),
    salt,
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memorySize,
    hashLength: kdf.hashLength,
    outputType: 'binary',
  });
  return globalThis.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [
    'encrypt',
    'decrypt',
  ]);
}

async function importVaultKey(rawVaultKey) {
  if (!(rawVaultKey instanceof Uint8Array) || rawVaultKey.length !== KEY_BYTES) {
    throw new VaultCryptoError('INVALID_KEY', 'Invalid vault key.');
  }
  return globalThis.crypto.subtle.importKey(
    'raw',
    rawVaultKey,
    { name: 'AES-GCM' },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function encryptBox(key, plaintext, aad) {
  const iv = randomBytes(GCM_IV_BYTES);
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: textEncoder.encode(aad),
      tagLength: GCM_TAG_BYTES * 8,
    },
    key,
    plaintext,
  );
  return {
    iv: bytesToBase64(iv),
    ciphertext: bytesToBase64(new Uint8Array(ciphertext)),
  };
}

async function decryptBox(key, box, aad, failureCode, failureMessage) {
  const iv = base64ToBytes(box.iv);
  const ciphertext = base64ToBytes(box.ciphertext);
  try {
    const plaintext = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: textEncoder.encode(aad),
        tagLength: GCM_TAG_BYTES * 8,
      },
      key,
      ciphertext,
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new VaultCryptoError(failureCode, failureMessage);
  }
}

async function sealPayload(rawVaultKey, data) {
  const key = await importVaultKey(rawVaultKey);
  const bytes = textEncoder.encode(JSON.stringify(data));
  return encryptBox(key, bytes, PAYLOAD_AAD);
}

function kdfHeader(salt, kdf) {
  return {
    algorithm: 'argon2id',
    salt: bytesToBase64(salt),
    memorySize: kdf.memorySize,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
    hashLength: kdf.hashLength,
  };
}

/**
 * Create a brand-new encrypted envelope and its random vault key.
 * @returns {Promise<{envelope: object, vaultKey: Uint8Array}>}
 */
export async function createVaultEnvelope(masterPassword, data, options = {}) {
  requirePrimitives();
  if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
    throw new VaultCryptoError('EMPTY_PASSWORD', 'Enter a master password.');
  }
  const kdf = { ...KDF_DEFAULTS, ...(options.kdf || {}) };
  const timestamp = options.timestamp || new Date().toISOString();
  const salt = randomBytes(16);
  const rawVaultKey = randomBytes(KEY_BYTES);
  const masterKey = await deriveMasterKey(masterPassword, salt, kdf);
  const wrappedKey = await encryptBox(masterKey, rawVaultKey, KEY_WRAP_AAD);
  const payload = await sealPayload(rawVaultKey, data);

  return {
    envelope: {
      format: ENVELOPE_FORMAT,
      version: ENVELOPE_VERSION,
      updatedAt: timestamp,
      kdf: kdfHeader(salt, kdf),
      wrappedKey,
      payload,
    },
    vaultKey: rawVaultKey,
  };
}

/**
 * Derive the master key and unwrap the vault key. Throws INVALID_PASSWORD when
 * the password is wrong (AES-GCM authentication fails).
 */
export async function unwrapVaultKey(envelope, masterPassword) {
  requirePrimitives();
  validateEnvelope(envelope);
  if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
    throw new VaultCryptoError('EMPTY_PASSWORD', 'Enter your master password.');
  }
  const salt = base64ToBytes(envelope.kdf.salt);
  const masterKey = await deriveMasterKey(masterPassword, salt, envelope.kdf);
  const raw = await decryptBox(
    masterKey,
    envelope.wrappedKey,
    KEY_WRAP_AAD,
    'INVALID_PASSWORD',
    'Incorrect master password.',
  );
  if (raw.length !== KEY_BYTES) {
    throw new VaultCryptoError('CORRUPTED_VAULT', 'The wrapped vault key is corrupted.');
  }
  return raw;
}

/**
 * Unlock an envelope with the master password.
 * @returns {Promise<{data: any, vaultKey: Uint8Array}>}
 */
export async function unlockEnvelope(envelope, masterPassword) {
  const rawVaultKey = await unwrapVaultKey(envelope, masterPassword);
  const key = await importVaultKey(rawVaultKey);
  const plaintext = await decryptBox(
    key,
    envelope.payload,
    PAYLOAD_AAD,
    'CORRUPTED_VAULT',
    'The vault data is corrupted or has been tampered with.',
  );
  let data;
  try {
    data = JSON.parse(textDecoder.decode(plaintext));
  } catch {
    throw new VaultCryptoError('CORRUPTED_VAULT', 'The decrypted vault data is unreadable.');
  }
  return { data, vaultKey: rawVaultKey };
}

/**
 * Encrypt a new payload revision with the in-memory vault key.
 */
export async function encryptVaultPayload(rawVaultKey, data) {
  requirePrimitives();
  return sealPayload(rawVaultKey, data);
}

/**
 * Replace the payload of an envelope (keeping format/KDF/wrapped key unless
 * rewrap was called) and bump the envelope revision timestamp.
 */
export function withPayload(envelope, payload, updatedAt) {
  return { ...envelope, payload, updatedAt };
}

/**
 * Re-wrap the existing vault key under a new master password and fresh salt.
 * The encrypted payload is untouched, so changing the password is fast.
 */
export async function rewrapEnvelope(envelope, newMasterPassword, rawVaultKey, timestamp) {
  requirePrimitives();
  validateEnvelope(envelope);
  if (typeof newMasterPassword !== 'string' || newMasterPassword.length === 0) {
    throw new VaultCryptoError('EMPTY_PASSWORD', 'Enter a new master password.');
  }
  if (!(rawVaultKey instanceof Uint8Array) || rawVaultKey.length !== KEY_BYTES) {
    throw new VaultCryptoError('INVALID_KEY', 'The vault is not unlocked.');
  }
  const kdf = {
    memorySize: envelope.kdf.memorySize,
    iterations: envelope.kdf.iterations,
    parallelism: envelope.kdf.parallelism,
    hashLength: envelope.kdf.hashLength,
  };
  const salt = randomBytes(16);
  const masterKey = await deriveMasterKey(newMasterPassword, salt, kdf);
  const wrappedKey = await encryptBox(masterKey, rawVaultKey, KEY_WRAP_AAD);
  return {
    ...envelope,
    updatedAt: timestamp,
    kdf: kdfHeader(salt, kdf),
    wrappedKey,
  };
}

/**
 * Small zeroization helper. JavaScript strings cannot be wiped, but raw key
 * buffers can be overwritten when the vault locks.
 */
export function wipeBytes(bytes) {
  if (bytes instanceof Uint8Array) bytes.fill(0);
}
