import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
globalThis.hashwasm = require('../vendor/argon2.umd.min.js');

const crypto = await import('../js/crypto.js');
const generator = await import('../js/generator.js');
const vault = await import('../js/vault.js');
const drive = await import('../js/drive.js');

const STRONG_PASSWORD = 'Thistle-Orbit-Meadow7-Cobalt';

// ---------------------------------------------------------------------------
// crypto
// ---------------------------------------------------------------------------

test('crypto: creates an envelope that contains no plaintext secrets', async () => {
  const data = vault.createVaultData();
  vault.addItem(data, 'login', {
    service: 'GitHub',
    username: 'octocat@example.com',
    password: 'super-secret-password-42',
    url: 'github.com',
    notes: 'recovery codes here',
  });

  const { envelope, vaultKey } = await crypto.createVaultEnvelope(STRONG_PASSWORD, data);
  assert.equal(crypto.validateEnvelope(envelope), true);
  assert.equal(envelope.format, 'ciphernest-vault');
  assert.equal(envelope.version, 1);
  assert.equal(envelope.kdf.algorithm, 'argon2id');
  assert.equal(envelope.kdf.memorySize, 65536);
  assert.equal(envelope.kdf.iterations, 3);
  assert.equal(vaultKey.length, 32);
  assert.notEqual(Buffer.from(vaultKey).toString('base64'), envelope.kdf.salt);

  const serialized = JSON.stringify(envelope);
  for (const secret of ['GitHub', 'octocat', 'super-secret-password-42', 'recovery codes']) {
    assert.equal(serialized.includes(secret), false, `envelope leaked ${secret}`);
  }
  assert.equal(Buffer.from(envelope.kdf.salt, 'base64').length, 16);
  assert.equal(Buffer.from(envelope.wrappedKey.ciphertext, 'base64').length, 48);
});

test('crypto: unlocks with the right password and rejects a wrong one', async () => {
  const data = vault.createVaultData();
  vault.addItem(data, 'note', { name: 'Safe combination', body: 'Left 24, right 11, left 7' });
  const { envelope } = await crypto.createVaultEnvelope(STRONG_PASSWORD, data);

  const unlocked = await crypto.unlockEnvelope(envelope, STRONG_PASSWORD);
  assert.deepEqual(unlocked.data, data);
  assert.equal(unlocked.vaultKey.length, 32);

  await assert.rejects(() => crypto.unlockEnvelope(envelope, 'Wrong-Password-123'), (error) => {
    assert.equal(error.name, 'VaultCryptoError');
    assert.equal(error.code, 'INVALID_PASSWORD');
    return true;
  });
});

test('crypto: tampering with the payload or wrapped key is detected', async () => {
  const data = vault.createVaultData();
  vault.addItem(data, 'note', { name: 'Test', body: 'hello' });
  const { envelope } = await crypto.createVaultEnvelope(STRONG_PASSWORD, data);

  const tamperedPayload = structuredClone(envelope);
  const cipher = Buffer.from(tamperedPayload.payload.ciphertext, 'base64');
  cipher[0] ^= 0x01;
  tamperedPayload.payload.ciphertext = cipher.toString('base64');
  await assert.rejects(() => crypto.unlockEnvelope(tamperedPayload, STRONG_PASSWORD), (error) => {
    assert.equal(error.code, 'CORRUPTED_VAULT');
    return true;
  });

  const tamperedKey = structuredClone(envelope);
  const wrapped = Buffer.from(tamperedKey.wrappedKey.ciphertext, 'base64');
  wrapped[0] ^= 0x01;
  tamperedKey.wrappedKey.ciphertext = wrapped.toString('base64');
  await assert.rejects(() => crypto.unlockEnvelope(tamperedKey, STRONG_PASSWORD), (error) => {
    assert.equal(error.code, 'INVALID_PASSWORD');
    return true;
  });

  const swappedPayload = structuredClone(envelope);
  swappedPayload.payload.iv = tamperedKey.wrappedKey.iv;
  await assert.rejects(() => crypto.unlockEnvelope(swappedPayload, STRONG_PASSWORD), (error) => {
    assert.equal(error.code, 'CORRUPTED_VAULT');
    return true;
  });
});

test('crypto: validateEnvelope rejects malformed and hostile envelopes', async () => {
  const data = vault.createVaultData();
  const { envelope } = await crypto.createVaultEnvelope(STRONG_PASSWORD, data);

  assert.throws(() => crypto.validateEnvelope(null), /not a VaultKeys/);
  assert.throws(() => crypto.validateEnvelope({ ...envelope, format: 'other' }), /Unsupported/);
  assert.throws(() => crypto.validateEnvelope({ ...envelope, version: 2 }), /Unsupported/);
  assert.throws(
    () => crypto.validateEnvelope({ ...envelope, kdf: { ...envelope.kdf, memorySize: 999999999 } }),
    /memorySize/,
  );
  assert.throws(
    () => crypto.validateEnvelope({ ...envelope, kdf: { ...envelope.kdf, iterations: 1 } }),
    /iterations/,
  );
  assert.throws(
    () => crypto.validateEnvelope({ ...envelope, kdf: { ...envelope.kdf, salt: 'AAAA' } }),
    /salt/i,
  );
  assert.throws(
    () => crypto.validateEnvelope({ ...envelope, wrappedKey: { ...envelope.wrappedKey, iv: 'AAAA' } }),
    /IV/,
  );
  assert.throws(
    () => crypto.validateEnvelope({ ...envelope, payload: { ...envelope.payload, ciphertext: 'AAAA' } }),
    /too short/,
  );
});

test('crypto: rewrap changes the master password without touching the payload', async () => {
  const data = vault.createVaultData();
  vault.addItem(data, 'login', { service: 'Email', username: 'me@example.com', password: 'pw' });
  const { envelope, vaultKey } = await crypto.createVaultEnvelope(STRONG_PASSWORD, data);

  const newPassword = 'Cobalt-Meadow-Orbit9-Thistle';
  const rewrapped = await crypto.rewrapEnvelope(envelope, newPassword, vaultKey, '2030-01-01T00:00:00.000Z');
  assert.equal(rewrapped.payload.ciphertext, envelope.payload.ciphertext);
  assert.equal(rewrapped.payload.iv, envelope.payload.iv);
  assert.notEqual(rewrapped.wrappedKey.ciphertext, envelope.wrappedKey.ciphertext);
  assert.notEqual(rewrapped.kdf.salt, envelope.kdf.salt);
  assert.equal(rewrapped.updatedAt, '2030-01-01T00:00:00.000Z');

  await assert.rejects(() => crypto.unlockEnvelope(rewrapped, STRONG_PASSWORD), (error) => error.code === 'INVALID_PASSWORD');
  const unlocked = await crypto.unlockEnvelope(rewrapped, newPassword);
  assert.deepEqual(unlocked.data, data);
  assert.deepEqual(unlocked.vaultKey, vaultKey);

  const current = await crypto.unwrapVaultKey(envelope, STRONG_PASSWORD);
  assert.equal(crypto.constantTimeEqual(current, vaultKey), true);
  await assert.rejects(() => crypto.unwrapVaultKey(envelope, 'incorrect-password'), (error) => {
    assert.equal(error.code, 'INVALID_PASSWORD');
    return true;
  });
});

test('crypto: payload can be re-encrypted under the same vault key', async () => {
  const data = vault.createVaultData();
  const { envelope, vaultKey } = await crypto.createVaultEnvelope(STRONG_PASSWORD, data);
  vault.addItem(data, 'note', { name: 'New note', body: 'added later' });
  const payload = await crypto.encryptVaultPayload(vaultKey, data);
  assert.notEqual(payload.ciphertext, envelope.payload.ciphertext);
  const next = crypto.withPayload(envelope, payload, vault.nextIsoTimestamp(envelope.updatedAt));
  const unlocked = await crypto.unlockEnvelope(next, STRONG_PASSWORD);
  assert.equal(unlocked.data.items.length, 1);
  assert.equal(unlocked.data.items[0].name, 'New note');
});

// ---------------------------------------------------------------------------
// strength scoring (password generator removed; scoring kept for the meters)
// ---------------------------------------------------------------------------

test('strength: scoring rejects common and short passwords and rewards strong ones', () => {
  for (const weak of ['', 'password', 'Password123!', 'P@ssw0rd', 'qwerty123456', '123456789012', 'aaaaaaaaaaaa', 'abcdefghijklmnop']) {
    assert.ok(generator.scorePassword(weak).score <= 1, `expected weak score for ${JSON.stringify(weak)}`);
  }
  const longRandom = 'vK8#mQ2$zR7!pL4@nX9&tB3%wY6^cF5*';
  assert.equal(generator.scorePassword(longRandom).score, 4);
  const passphrase = 'Abacus7-Abdomen-Abdominal-Abide-Ability-Able';
  const score = generator.scorePassword(passphrase);
  assert.equal(score.score, 3);
  assert.ok(score.bits > 80 && score.bits < 88);
  assert.match(score.feedback, /VaultKeys/);

  assert.equal(generator.validateMasterPassword('short').ok, false);
  assert.equal(generator.validateMasterPassword('Password123!').ok, false);
  assert.equal(generator.validateMasterPassword(STRONG_PASSWORD).ok, true);
  assert.equal(generator.validateMasterPassword(passphrase).ok, true);
});

// ---------------------------------------------------------------------------
// vault
// ---------------------------------------------------------------------------

test('vault: add, update, favorite, delete, and search items', () => {
  const data = vault.createVaultData();
  assert.equal(data.items.length, 0);

  const login = vault.addItem(data, 'login', {
    service: '  GitHub  ',
    tag: '  Work   account ',
    username: '  octocat  ',
    password: ' p@ss word ',
    url: 'github.com/login',
    notes: 'Recovery codes',
  });
  assert.equal(login.fields.service, 'GitHub');
  assert.equal(login.fields.tag, 'Work account');
  assert.equal(login.name, 'octocat', 'logins are named after their username/email');
  assert.equal(vault.itemTitle(login), 'Work account', 'account tag is the visible login title');
  assert.equal(login.fields.password, ' p@ss word ', 'passwords must not be trimmed');
  assert.equal(login.fields.url, 'https://github.com/login');
  assert.equal('totp' in login.fields, false, 'removed authenticator field is not part of logins');

  const bank = vault.addItem(data, 'bank', {
    name: 'Primary savings',
    bankName: 'HDFC Bank',
    accountNumber: '001122334455',
    ifsc: 'HDFC0001234',
    customerId: 'CUST9988',
  });
  const note = vault.addItem(data, 'note', { name: 'Wi-Fi', body: 'Network: Home\nPassword: abcdef' });

  assert.deepEqual(vault.countItems(data.items), { all: 3, favorites: 0, login: 1, bank: 1, note: 1 });

  // Search tokens may appear in different fields, and are case-insensitive.
  assert.deepEqual(vault.selectItems(data.items, { query: 'hdfc 4455' }).map((i) => i.name), ['Primary savings']);
  assert.deepEqual(vault.selectItems(data.items, { query: 'github octocat' }).map((i) => i.name), ['octocat']);
  assert.deepEqual(vault.selectItems(data.items, { query: 'my github' }).length, 0, 'old name field is ignored for logins');
  assert.deepEqual(vault.selectItems(data.items, { view: 'note', query: 'password' }).map((i) => i.name), ['Wi-Fi']);
  assert.equal(vault.selectItems(data.items, { query: 'nothing-matches' }).length, 0);
  assert.equal(vault.selectItems(data.items, { view: 'favorites' }).length, 0);

  vault.setFavorite(data, login.id, true);
  vault.setFavorite(data, note.id, true);
  assert.equal(vault.selectItems(data.items, { view: 'favorites' }).length, 2);
  assert.equal(vault.countItems(data.items).favorites, 2);

  const updated = vault.updateItem(data, bank.id, {
    name: 'Primary savings',
    bankName: 'HDFC Bank',
    accountHolder: 'A Person',
    accountNumber: '001122334455',
    ifsc: 'HDFC0001234',
    customerId: 'CUST9988',
    notes: 'Joint account',
  });
  assert.equal(updated.fields.accountHolder, 'A Person');
  assert.equal(updated.fields.branch, '');
  assert.equal(updated.createdAt, bank.createdAt);

  const moved = vault.updateItem(data, login.id, {
    service: 'GitLab',
    username: 'octocat@example.com',
    password: ' p@ss word ',
  });
  assert.equal(moved.name, 'octocat@example.com');
  assert.equal(moved.fields.service, 'GitLab');
  assert.equal(moved.fields.tag, '', 'clearing the tag falls back to the email ID');
  assert.equal(vault.itemTitle(moved), 'octocat@example.com');

  assert.equal(vault.deleteItem(data, note.id), true);
  assert.equal(vault.deleteItem(data, note.id), false);
  assert.equal(data.items.length, 2);
});

test('vault: validation produces field-specific errors', () => {
  const data = vault.createVaultData();
  const expectFieldError = (fn, field, pattern) => {
    assert.throws(fn, (error) => {
      assert.equal(error.name, 'VaultValidationError');
      assert.equal(error.field, field);
      assert.match(error.message, pattern);
      return true;
    });
  };

  expectFieldError(() => vault.addItem(data, 'login', { service: '', username: 'a', password: 'b' }), 'service', /required/);
  expectFieldError(() => vault.addItem(data, 'login', { service: 'Gmail', username: '', password: 'b' }), 'username', /required/);
  expectFieldError(() => vault.addItem(data, 'login', { service: 'Gmail', username: 'a', password: '' }), 'password', /required/);
  expectFieldError(
    () => vault.addItem(data, 'login', { service: 'Gmail', username: 'a', password: 'b', url: 'javascript:alert(1)' }),
    'url',
    /website/i,
  );
  expectFieldError(() => vault.addItem(data, 'bank', { name: 'X', accountNumber: '' }), 'accountNumber', /required/);
  expectFieldError(() => vault.addItem(data, 'bank', { name: '', accountNumber: '123' }), 'name', /name/i);
  expectFieldError(() => vault.addItem(data, 'note', { name: 'X', body: '   ' }), 'body', /required|write/i);
  assert.equal(data.items.length, 0, 'failed validation must not add an item');
  assert.throws(() => vault.addItem(data, 'unknown', { name: 'X' }), /Unknown item type/);
  assert.throws(() => vault.addItem(data, 'authenticator', { name: 'X', secret: 'ABC' }), /Unknown item type/);
});

test('vault: sanitizeVaultData repairs shapes, migrates services, and drops legacy authenticators', () => {
  const now = new Date().toISOString();
  const raw = {
    version: 1,
    createdAt: now,
    updatedAt: now,
    items: [
      { id: 'a', type: 'login', name: 'GitHub', favorite: true, fields: { username: 'u', password: 'p', tag: '  Mom  ', evil: 'x' } },
      { id: 'b', type: 'login', name: 'me@example.com', fields: { username: 'me@example.com', password: 'p2', url: 'https://www.example.com/login' } },
      { id: 'c', type: 'login', name: 'me@example.com', fields: { username: 'me@example.com', password: 'p3' } },
      { id: 'd', type: 'login', name: 'Old', fields: { service: '  Gmail ', username: 'me@gmail.com', password: 'p4' } },
      { id: 'a', type: 'note', name: '', fields: { body: 42 } },
      { id: 'old-auth', type: 'authenticator', name: 'Old 2FA', fields: { secret: 'JBSWY3DPEHPK3PXP' } },
      'junk',
    ],
  };
  assert.throws(() => vault.sanitizeVaultData(raw), /invalid/i);

  raw.items.pop();
  const clean = vault.sanitizeVaultData(raw);
  assert.equal(clean.items.length, 5, 'legacy authenticator item is skipped');
  assert.equal(clean.items.some((item) => item.type === 'authenticator'), false);
  assert.equal(clean.items[0].fields.service, 'GitHub', 'service inferred from legacy login name');
  assert.equal(clean.items[0].fields.tag, 'Mom');
  assert.equal(clean.items[0].fields.url, '');
  assert.equal('evil' in clean.items[0].fields, false);
  assert.equal('totp' in clean.items[0].fields, false);
  assert.equal(clean.items[1].fields.service, 'example.com', 'service inferred from website hostname');
  assert.equal(clean.items[2].fields.service, 'Other', 'falls back to Other');
  assert.equal(clean.items[3].fields.service, 'Gmail');
  assert.notEqual(clean.items[4].id, clean.items[0].id, 'duplicate IDs are regenerated');
  assert.equal(clean.items[4].fields.body, '');
  assert.equal(clean.items[4].name, 'Secure note');

  assert.throws(() => vault.sanitizeVaultData({ ...raw, version: 2 }), /version/i);
  assert.throws(() => vault.sanitizeVaultData({ ...raw, items: [{ type: 'alien', name: 'X' }] }), /unknown type/i);
});

test('vault: groupLoginsByService groups case-insensitively and sorts accounts', () => {
  const data = vault.createVaultData();
  vault.addItem(data, 'login', { service: 'Gmail', username: 'zoe@gmail.com', password: 'a' });
  vault.addItem(data, 'login', { service: 'gmail', username: 'adam@gmail.com', password: 'b' });
  vault.addItem(data, 'login', { service: 'Instagram', username: 'zoe', password: 'c' });
  vault.addItem(data, 'login', { service: '  GMAIL ', username: 'mia@gmail.com', password: 'd' });
  vault.addItem(data, 'bank', { name: 'Bank', accountNumber: '12345678' });

  const groups = vault.groupLoginsByService(data.items);
  assert.equal(groups.length, 2, 'non-login items are ignored');
  assert.deepEqual(groups.map((g) => g.key), ['gmail', 'instagram']);
  const gmail = groups.find((g) => g.key === 'gmail');
  assert.equal(gmail.service, 'GMAIL', 'first casing seen in vault order is kept');
  assert.equal(gmail.count, 3);
  assert.deepEqual(gmail.accounts.map((a) => vault.itemTitle(a)), ['adam@gmail.com', 'mia@gmail.com', 'zoe@gmail.com']);

  const filtered = vault.groupLoginsByService(data.items, { query: 'instagram' });
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].service, 'Instagram');

  const recent = vault.groupLoginsByService(data.items, { sort: 'recent' });
  assert.equal(recent.length, 2);
  assert.equal(vault.serviceKey('  My   Service '), 'my service');
});

test('vault: optional account tags label accounts and stay searchable', () => {
  const data = vault.createVaultData();
  const untagged = vault.addItem(data, 'login', {
    service: 'Gmail',
    username: 'me@gmail.com',
    password: 'pw',
    url: 'https://mail.google.com',
  });
  assert.equal(untagged.fields.tag, '');
  assert.equal(vault.itemTitle(untagged), 'me@gmail.com');
  assert.equal(vault.itemSubtitle(untagged), 'Gmail · mail.google.com');

  const tagged = vault.addItem(data, 'login', {
    service: 'Gmail',
    tag: 'Mom',
    username: 'mom@gmail.com',
    password: 'pw',
    url: 'https://mail.google.com',
  });
  assert.equal(vault.itemTitle(tagged), 'Mom');
  assert.equal(vault.itemSubtitle(tagged), 'Gmail · mom@gmail.com · mail.google.com');
  assert.equal(vault.itemAccessibleSummary(tagged), 'Login: Mom. Gmail · mom@gmail.com · mail.google.com');

  assert.deepEqual(vault.selectItems(data.items, { query: 'mom' }).map((i) => i.name), ['mom@gmail.com']);
  assert.deepEqual(vault.selectItems(data.items, { query: 'me@gmail' }).map((i) => i.name), ['me@gmail.com']);

  const group = vault.groupLoginsByService(data.items).find((g) => g.key === 'gmail');
  assert.deepEqual(group.accounts.map(vault.itemTitle), ['me@gmail.com', 'Mom'], 'accounts sort by their visible label');

  // A company/owner style tag is just another label under the service.
  const company = vault.addItem(data, 'login', {
    service: 'Gmail',
    tag: 'Wealthshri — Mutual fund account',
    username: 'ops@wealthshri.example',
    password: 'pw',
  });
  assert.equal(vault.itemTitle(company), 'Wealthshri — Mutual fund account');
  assert.equal(vault.itemSubtitle(company), 'Gmail · ops@wealthshri.example');
  assert.deepEqual(vault.selectItems(data.items, { query: 'wealthshri mutual' }).map(vault.itemTitle), ['Wealthshri — Mutual fund account']);
});

test('vault: masking, titles, and subtitles do not expose secrets', () => {
  assert.equal(vault.maskSecret('supersecret'), '••••••••••••');
  assert.equal(vault.maskSecret('001122334455', true), '•••••• 4455');
  assert.equal(vault.maskSecret('1234', true), '••••••••••••');
  const bank = { type: 'bank', name: 'X', fields: { bankName: 'HDFC', accountNumber: '001122334455' } };
  assert.equal(vault.itemSubtitle(bank), 'HDFC · ••4455');
  assert.equal(vault.itemTitle(bank), 'X');
  const login = {
    type: 'login',
    name: 'me@example.com',
    fields: { service: 'Gmail', username: 'me@example.com', url: 'https://mail.google.com/login', password: 'secret' },
  };
  assert.equal(vault.itemTitle(login), 'me@example.com');
  assert.equal(vault.itemSubtitle(login), 'Gmail · mail.google.com');
  const noUrl = { type: 'login', name: 'me', fields: { service: 'Claude', username: 'me', password: 'secret' } };
  assert.equal(vault.itemSubtitle(noUrl), 'Claude');
  assert.equal(vault.itemAccessibleSummary(login), 'Login: me@example.com. Gmail · mail.google.com');
  assert.equal(vault.hostnameFromUrl('not a url'), 'not a url');
});

// ---------------------------------------------------------------------------
// Drive transport (pure API functions with mocked fetch)
// ---------------------------------------------------------------------------

function jsonResponse(body, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
    text: async () => (typeof body === 'string' ? body : JSON.stringify(body)),
  };
}

test('drive: list, upload, and download use the app data folder with bearer auth', async () => {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url: String(url), options });
    if (String(url).includes('spaces=appDataFolder')) {
      return jsonResponse({ files: [{ id: 'old', modifiedTime: '2026-01-01T00:00:00.000Z' }, { id: 'new', modifiedTime: '2026-02-01T00:00:00.000Z' }] });
    }
    if (String(url).startsWith('https://www.googleapis.com/drive/v3/files?') && options.method === 'POST') {
      return jsonResponse({ id: 'created-id', name: drive.BACKUP_FILENAME, modifiedTime: '2026-03-01T00:00:00.000Z' });
    }
    if (String(url).startsWith('https://www.googleapis.com/upload/drive/v3/files/')) {
      return jsonResponse({ id: 'created-id', name: drive.BACKUP_FILENAME, modifiedTime: '2026-03-01T00:00:00.000Z' });
    }
    if (String(url).includes('alt=media')) {
      return jsonResponse({ format: 'ciphernest-vault', version: 1 });
    }
    throw new Error(`unexpected request ${url}`);
  };

  const found = await drive.driveFindBackup('token-123', fetchImpl);
  assert.equal(found.id, 'new');
  assert.equal(calls[0].options.headers.Authorization, 'Bearer token-123');
  assert.match(calls[0].url, /spaces=appDataFolder/);
  assert.equal(new URL(calls[0].url).searchParams.get('q'), "name = 'ciphernest-backup.json' and trashed = false");

  const uploaded = await drive.driveUploadBackup('token-123', '{"encrypted":true}', null, fetchImpl);
  assert.equal(uploaded.id, 'created-id');
  const postCall = calls.find((c) => c.options.method === 'POST');
  assert.deepEqual(JSON.parse(postCall.options.body).parents, ['appDataFolder']);
  const patchCall = calls.find((c) => c.url.includes('uploadType=media'));
  assert.equal(patchCall.options.body, '{"encrypted":true}');
  assert.equal(patchCall.options.headers.Authorization, 'Bearer token-123');

  const overwritten = await drive.driveUploadBackup('token-123', '{"encrypted":false}', 'existing-id', fetchImpl);
  assert.equal(overwritten.id, 'created-id');
  assert.equal(calls.filter((c) => c.options.method === 'POST').length, 1, 'overwrite must not create another file');

  const downloaded = await drive.driveDownloadBackup('token-123', 'created-id', async (url) => {
    assert.match(String(url), /files\/created-id\?alt=media/);
    return jsonResponse('{"format":"ciphernest-vault","version":1}');
  });
  assert.equal(downloaded.format, 'ciphernest-vault');
});

test('drive: errors are mapped to actionable codes', async () => {
  await assert.rejects(
    () => drive.driveFindBackup('', async () => jsonResponse({})),
    (error) => error.code === 'SESSION_EXPIRED',
  );
  await assert.rejects(
    () => drive.driveFindBackup('token', async () => jsonResponse({ error: { message: 'Invalid Credentials' } }, 401)),
    (error) => error.code === 'SESSION_EXPIRED' && error.status === 401,
  );
  await assert.rejects(
    () => drive.driveDownloadBackup('token', 'id', async () => jsonResponse({ error: { message: 'File not found' } }, 404)),
    (error) => error.code === 'FILE_NOT_FOUND',
  );
  await assert.rejects(
    () => drive.driveDownloadBackup('token', 'id', async () => jsonResponse({ error: { message: 'Drive API disabled' } }, 403)),
    (error) => error.code === 'ACCESS_DENIED' && error.message.includes('Drive API disabled'),
  );
  await assert.rejects(
    () => drive.driveFindBackup('token', async () => { throw new TypeError('offline'); }),
    (error) => error.code === 'NETWORK',
  );
  await assert.rejects(
    () => drive.driveDownloadBackup('token', 'id', async () => jsonResponse('not json')),
    (error) => error.code === 'INVALID_BACKUP',
  );
});
