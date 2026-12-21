/**
 * Vault data model, item schemas, validation, and query helpers.
 * Everything in this module operates on plaintext data already unlocked in memory.
 */

export const VAULT_DATA_VERSION = 1;

export const DEFAULT_SERVICE = 'Other';

export const ITEM_TYPES = Object.freeze({
  login: {
    label: 'Login',
    plural: 'Logins',
    description: 'Accounts grouped by service or app',
    addDescription: 'Service, account tag, email or username, password, website, and notes',
    icon: 'key',
  },
  bank: {
    label: 'Bank account',
    plural: 'Bank accounts',
    description: 'Account and net-banking details',
    addDescription: 'Account number, IFSC, customer ID, and more',
    icon: 'bank',
  },
  note: {
    label: 'Secure note',
    plural: 'Secure notes',
    description: 'Private text and recovery codes',
    addDescription: 'Anything you want to keep encrypted',
    icon: 'note',
  },
});

export const TYPE_ORDER = Object.freeze(['login', 'bank', 'note']);

/**
 * Field definitions drive the editor form and the detail view.
 * type: text | password | textarea | url
 * sensitive: masked by default in the detail view with a reveal button
 * partial: when sensitive, reveal only the last 4 characters by default
 *
 * Logins are grouped by `service` (for example Gmail or Instagram). Each login
 * is still its own encrypted item, so every account keeps its own password,
 * notes, favorite flag, and timestamps.
 */
export const FIELD_SCHEMAS = Object.freeze({
  login: Object.freeze([
    {
      key: 'service',
      label: 'Service or app',
      type: 'text',
      required: true,
      copy: false,
      placeholder: 'e.g. Gmail, Instagram, Claude',
      autocomplete: 'off',
      helper: 'Accounts with the same service name are grouped together, like pages in a diary.',
    },
    {
      key: 'tag',
      label: 'Account tag or name',
      type: 'text',
      copy: false,
      placeholder: 'e.g. Mom, Dad, Wealthshri — Mutual fund account',
      autocomplete: 'off',
      helper: 'Optional. Shown as the main label so you can tell accounts apart; the email ID stays underneath.',
    },
    {
      key: 'username',
      label: 'Username or email',
      type: 'text',
      required: true,
      copy: true,
      placeholder: 'you@example.com',
      autocomplete: 'off',
      inputmode: 'email',
    },
    {
      key: 'password',
      label: 'Password',
      type: 'password',
      required: true,
      copy: true,
      sensitive: true,
      placeholder: 'Enter the account password',
      autocomplete: 'new-password',
    },
    {
      key: 'url',
      label: 'Website',
      type: 'url',
      copy: false,
      placeholder: 'https://example.com',
      autocomplete: 'off',
      inputmode: 'url',
    },
    {
      key: 'notes',
      label: 'Notes',
      type: 'textarea',
      placeholder: 'Recovery codes, security answers, anything else…',
      autocomplete: 'off',
      optionalLabel: true,
    },
  ]),
  bank: Object.freeze([
    {
      key: 'bankName',
      label: 'Bank name',
      type: 'text',
      copy: false,
      placeholder: 'e.g. HDFC Bank, Chase, SBI',
      autocomplete: 'off',
    },
    {
      key: 'accountHolder',
      label: 'Account holder name',
      type: 'text',
      copy: true,
      placeholder: 'Name on the account',
      autocomplete: 'off',
    },
    {
      key: 'accountNumber',
      label: 'Account number',
      type: 'text',
      required: true,
      copy: true,
      sensitive: true,
      partial: true,
      placeholder: 'Account number',
      autocomplete: 'off',
      inputmode: 'numeric',
    },
    {
      key: 'ifsc',
      label: 'IFSC / routing number',
      type: 'text',
      copy: true,
      placeholder: 'e.g. HDFC0001234',
      autocomplete: 'off',
    },
    {
      key: 'branch',
      label: 'Branch',
      type: 'text',
      copy: false,
      placeholder: 'Branch name or address',
      autocomplete: 'off',
    },
    {
      key: 'customerId',
      label: 'Customer ID / CRN',
      type: 'text',
      copy: true,
      sensitive: true,
      placeholder: 'Net-banking customer ID',
      autocomplete: 'off',
    },
    {
      key: 'netbankingPassword',
      label: 'Net-banking password',
      type: 'password',
      copy: true,
      sensitive: true,
      placeholder: 'Optional',
      autocomplete: 'new-password',
    },
    {
      key: 'registeredMobile',
      label: 'Registered mobile',
      type: 'text',
      copy: true,
      placeholder: 'Mobile number linked to the account',
      autocomplete: 'off',
      inputmode: 'tel',
    },
    {
      key: 'registeredEmail',
      label: 'Registered email',
      type: 'text',
      copy: true,
      placeholder: 'Email linked to the account',
      autocomplete: 'off',
      inputmode: 'email',
    },
    {
      key: 'notes',
      label: 'Notes',
      type: 'textarea',
      placeholder: 'Nominee, locker, branch timings, anything else…',
      autocomplete: 'off',
      optionalLabel: true,
    },
  ]),
  note: Object.freeze([
    {
      key: 'body',
      label: 'Note',
      type: 'textarea',
      required: true,
      rows: 11,
      placeholder: 'Write anything you want to keep private…',
      autocomplete: 'off',
    },
  ]),
});

export class VaultValidationError extends Error {
  constructor(message, field = null, code = 'VALIDATION') {
    super(message);
    this.name = 'VaultValidationError';
    this.field = field;
    this.code = code;
  }
}

export function fieldDefault(field) {
  if (field.default !== undefined) return String(field.default);
  return '';
}

export function nextIsoTimestamp(...previousValues) {
  let time = Date.now();
  for (const previous of previousValues) {
    if (!previous) continue;
    const parsed = Date.parse(previous);
    if (!Number.isNaN(parsed) && parsed >= time) time = parsed + 1;
  }
  return new Date(time).toISOString();
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function newId() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function createVaultData() {
  const now = new Date().toISOString();
  return { version: VAULT_DATA_VERSION, createdAt: now, updatedAt: now, items: [] };
}

export function defaultFields(type) {
  const fields = {};
  for (const field of FIELD_SCHEMAS[type]) fields[field.key] = fieldDefault(field);
  return fields;
}

function normalizeWebsite(value, fieldKey) {
  let candidate = value.trim();
  if (!candidate) return '';
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate)) candidate = `https://${candidate}`;
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new VaultValidationError('Enter a valid website address.', fieldKey);
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new VaultValidationError('Website must start with http:// or https://.', fieldKey);
  }
  if (!url.hostname) {
    throw new VaultValidationError('Enter a valid website address.', fieldKey);
  }
  return url.toString();
}

/** Trim, collapse repeated spaces, and cap a service name. */
export function normalizeServiceName(value) {
  return String(value ?? '').trim().replace(/\s+/g, ' ').slice(0, 80);
}

/** Case-insensitive grouping key for a service name. */
export function serviceKey(service) {
  return normalizeServiceName(service).toLowerCase();
}

/**
 * Validate and normalize raw form input for a type.
 * Passwords and notes keep their exact characters (no trimming).
 * Login items take their display name from the username/email, because inside a
 * service page each account is identified by its email ID.
 */
export function normalizeItemInput(type, rawInput) {
  if (!ITEM_TYPES[type]) throw new VaultValidationError('Unknown item type.');
  const schema = FIELD_SCHEMAS[type];
  const input = isPlainObject(rawInput) ? rawInput : {};

  const rawName = typeof input.name === 'string' ? input.name.trim().replace(/\s+/g, ' ') : '';
  if (type !== 'login') {
    if (!rawName) throw new VaultValidationError('Give this item a name.', 'name');
    if (rawName.length > 120) throw new VaultValidationError('Keep the name under 120 characters.', 'name');
  }

  const fields = {};
  for (const field of schema) {
    let value = input[field.key];
    value = value === undefined || value === null ? '' : String(value);

    switch (field.type) {
      case 'password':
        // Never trim passwords.
        break;
      case 'textarea':
        if (!field.required) value = value.replace(/\s+$/g, '');
        break;
      case 'url':
        value = normalizeWebsite(value, field.key);
        break;
      default:
        value = value.trim();
        break;
    }

    if (field.key === 'service') value = normalizeServiceName(value);
    if (field.key === 'tag') value = normalizeServiceName(value);
    fields[field.key] = value;
  }

  for (const field of schema) {
    if (field.required && !String(fields[field.key] ?? '').trim()) {
      const label = field.label.replace(/\s*\(optional\)\s*/i, '');
      throw new VaultValidationError(`${label} is required.`, field.key);
    }
  }

  // A note with only whitespace is empty.
  if (type === 'note' && !fields.body.trim()) {
    throw new VaultValidationError('Write something in your note.', 'body');
  }

  const name = type === 'login' ? fields.username.slice(0, 120) : rawName;
  return { name, fields };
}

export function findItem(data, id) {
  return data.items.find((item) => item.id === id) || null;
}

export function addItem(data, type, input) {
  const { name, fields } = normalizeItemInput(type, input);
  const timestamp = nextIsoTimestamp(data.updatedAt);
  const item = {
    id: newId(),
    type,
    name,
    favorite: false,
    fields,
    createdAt: timestamp,
    updatedAt: timestamp,
  };
  data.items.unshift(item);
  data.updatedAt = timestamp;
  return item;
}

export function updateItem(data, id, rawInput) {
  const existing = findItem(data, id);
  if (!existing) throw new VaultValidationError('This item no longer exists.');
  const { name, fields } = normalizeItemInput(existing.type, rawInput);
  const timestamp = nextIsoTimestamp(data.updatedAt, existing.updatedAt);
  existing.name = name;
  existing.fields = fields;
  existing.updatedAt = timestamp;
  data.updatedAt = timestamp;
  return existing;
}

export function deleteItem(data, id) {
  const index = data.items.findIndex((item) => item.id === id);
  if (index === -1) return false;
  data.items.splice(index, 1);
  data.updatedAt = nextIsoTimestamp(data.updatedAt);
  return true;
}

export function setFavorite(data, id, favorite) {
  const item = findItem(data, id);
  if (!item) throw new VaultValidationError('This item no longer exists.');
  const next = Boolean(favorite);
  if (item.favorite === next) return item;
  const timestamp = nextIsoTimestamp(data.updatedAt, item.updatedAt);
  item.favorite = next;
  item.updatedAt = timestamp;
  data.updatedAt = timestamp;
  return item;
}

export function toggleFavorite(data, id) {
  const item = findItem(data, id);
  if (!item) throw new VaultValidationError('This item no longer exists.');
  return setFavorite(data, id, !item.favorite);
}

/**
 * Guess a service name for a login saved before grouping existed (or with a
 * missing service field). Prefers the old item name when it looks like a
 * service ("GitHub"), then the website hostname, and falls back to "Other".
 */
export function inferServiceName(item) {
  const fields = item?.fields || {};
  const explicit = normalizeServiceName(fields.service);
  if (explicit) return explicit;
  const name = typeof item?.name === 'string' ? item.name.trim().replace(/\s+/g, ' ') : '';
  if (name && !name.includes('@')) return name.slice(0, 80);
  const host = hostnameFromUrl(fields.url || '');
  if (host && host.includes('.')) return normalizeServiceName(host.replace(/^www\./i, ''));
  return DEFAULT_SERVICE;
}

/**
 * Validate and repair decrypted vault data coming from storage or a backup.
 * Throws if the structure is not a VaultKeys vault.
 * Legacy authenticator items from older backups are dropped because that
 * feature has been removed; all other items are repaired and kept.
 */
export function sanitizeVaultData(raw) {
  if (!isPlainObject(raw)) throw new VaultValidationError('Vault data is not valid.');
  if (raw.version !== VAULT_DATA_VERSION) {
    throw new VaultValidationError('Unsupported vault data version.', null, 'UNSUPPORTED_VERSION');
  }
  if (!Array.isArray(raw.items)) throw new VaultValidationError('Vault items are missing.');

  const now = new Date().toISOString();
  const createdAt = typeof raw.createdAt === 'string' && !Number.isNaN(Date.parse(raw.createdAt)) ? raw.createdAt : now;
  const updatedAt = typeof raw.updatedAt === 'string' && !Number.isNaN(Date.parse(raw.updatedAt)) ? raw.updatedAt : createdAt;
  const seenIds = new Set();
  const items = [];

  for (const rawItem of raw.items) {
    if (!isPlainObject(rawItem)) throw new VaultValidationError('An item in the vault is invalid.');
    const type = rawItem.type;
    if (type === 'authenticator') continue; // Removed feature: drop legacy authenticator items.
    if (!ITEM_TYPES[type]) throw new VaultValidationError('An item has an unknown type.');
    let id = typeof rawItem.id === 'string' && rawItem.id.length > 0 && rawItem.id.length <= 100 ? rawItem.id : newId();
    if (seenIds.has(id)) id = newId();
    seenIds.add(id);

    const name = typeof rawItem.name === 'string' && rawItem.name.trim() ? rawItem.name.trim().slice(0, 120) : ITEM_TYPES[type].label;
    const fields = defaultFields(type);
    if (isPlainObject(rawItem.fields)) {
      for (const field of FIELD_SCHEMAS[type]) {
        if (typeof rawItem.fields[field.key] === 'string') fields[field.key] = rawItem.fields[field.key];
      }
    }
    if (type === 'login') {
      fields.service = normalizeServiceName(inferServiceName({ name, fields })) || DEFAULT_SERVICE;
      fields.tag = normalizeServiceName(fields.tag);
    }
    const itemCreated = typeof rawItem.createdAt === 'string' && !Number.isNaN(Date.parse(rawItem.createdAt)) ? rawItem.createdAt : createdAt;
    const itemUpdated = typeof rawItem.updatedAt === 'string' && !Number.isNaN(Date.parse(rawItem.updatedAt)) ? rawItem.updatedAt : itemCreated;
    items.push({
      id,
      type,
      name,
      favorite: rawItem.favorite === true,
      fields,
      createdAt: itemCreated,
      updatedAt: itemUpdated,
    });
  }

  return { version: VAULT_DATA_VERSION, createdAt, updatedAt, items };
}

export function countItems(items) {
  const counts = { all: items.length, favorites: 0, login: 0, bank: 0, note: 0 };
  for (const item of items) {
    counts[item.type] = (counts[item.type] || 0) + 1;
    if (item.favorite) counts.favorites += 1;
  }
  return counts;
}

/** Visible title for an item: account tag (or email ID) for logins, name for everything else. */
export function itemTitle(item) {
  if (!item) return '';
  if (item.type === 'login') {
    const tag = String(item.fields?.tag ?? '').trim();
    if (tag) return tag;
    const username = String(item.fields?.username ?? '').trim();
    if (username) return username;
  }
  return item.name || '';
}

export function matchesQuery(item, query) {
  const tokens = String(query || '')
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) return true;
  const haystack = [itemTitle(item), item.name, ITEM_TYPES[item.type].label, ...Object.values(item.fields)]
    .join('\n')
    .toLowerCase();
  return tokens.every((token) => haystack.includes(token));
}

/**
 * Filter and sort items for a vault view.
 * view: 'all' | 'favorites' | 'login' | 'bank' | 'note'
 */
export function selectItems(items, { view = 'all', query = '', sort = 'recent' } = {}) {
  let selected = items.filter((item) => {
    if (view === 'favorites' && !item.favorite) return false;
    if (item.type === view || view === 'all' || view === 'favorites') {
      return matchesQuery(item, query);
    }
    return false;
  });
  selected = [...selected];
  if (sort === 'name') {
    selected.sort((a, b) => itemTitle(a).localeCompare(itemTitle(b), undefined, { sensitivity: 'base' }));
  } else if (sort === 'created') {
    selected.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  } else {
    selected.sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  }
  return selected;
}

/**
 * Group login items into service "pages" for the Logins view.
 * Each group keeps its own display name (first casing seen), a stable key,
 * and the accounts sorted by email/username.
 * @param {Array} items
 * @param {{sort?: 'name' | 'recent' | 'created', query?: string}} options
 */
export function groupLoginsByService(items, { sort = 'name', query = '' } = {}) {
  const groups = new Map();
  for (const item of items) {
    if (item.type !== 'login') continue;
    if (query && !matchesQuery(item, query)) continue;
    const service = normalizeServiceName(item.fields.service) || DEFAULT_SERVICE;
    const key = service.toLowerCase();
    let group = groups.get(key);
    if (!group) {
      group = { key, service, accounts: [], count: 0, updatedAt: 0, createdAt: 0 };
      groups.set(key, group);
    }
    group.accounts.push(item);
    group.updatedAt = Math.max(group.updatedAt, Date.parse(item.updatedAt) || 0);
    group.createdAt = Math.max(group.createdAt, Date.parse(item.createdAt) || 0);
  }
  const list = [...groups.values()];
  for (const group of list) {
    group.accounts.sort((a, b) => itemTitle(a).localeCompare(itemTitle(b), undefined, { sensitivity: 'base' }));
    group.count = group.accounts.length;
  }
  if (sort === 'recent') list.sort((a, b) => b.updatedAt - a.updatedAt);
  else if (sort === 'created') list.sort((a, b) => b.createdAt - a.createdAt);
  else list.sort((a, b) => a.service.localeCompare(b.service, undefined, { sensitivity: 'base' }));
  return list;
}

export function getField(type, key) {
  const schema = FIELD_SCHEMAS[type] || [];
  return schema.find((field) => field.key === key) || null;
}

/** Fields to show in the detail view (optional empty fields are hidden). */
export function detailFields(item) {
  return FIELD_SCHEMAS[item.type]
    .map((field) => ({ ...field, value: item.fields[field.key] ?? '' }))
    .filter((field) => field.value !== '');
}

export function maskSecret(value, partial = false) {
  const text = String(value ?? '');
  if (!text) return '';
  if (partial && text.length > 4) return `•••••• ${text.slice(-4)}`;
  return '••••••••••••';
}

export function hostnameFromUrl(url) {
  try {
    return new URL(url).hostname.replace(/^www\./i, '');
  } catch {
    return url || '';
  }
}

/** One-line summary under the item title on cards. */
export function itemSubtitle(item) {
  const f = item.fields;
  switch (item.type) {
    case 'login': {
      const parts = [];
      if (f.service) parts.push(normalizeServiceName(f.service));
      if (String(f.tag ?? '').trim() && String(f.username ?? '').trim()) parts.push(String(f.username).trim());
      if (f.url) parts.push(hostnameFromUrl(f.url));
      return parts.join(' · ') || 'Login';
    }
    case 'bank': {
      const parts = [];
      if (f.bankName) parts.push(f.bankName);
      if (f.accountNumber) {
        const last4 = f.accountNumber.length > 4 ? `••${f.accountNumber.slice(-4)}` : maskSecret(f.accountNumber, true);
        parts.push(last4);
      }
      return parts.join(' · ') || 'Bank account';
    }
    case 'note': {
      const firstLine = String(f.body || '')
        .split(/\r?\n/)
        .map((line) => line.trim())
        .find(Boolean);
      if (!firstLine) return 'Secure note';
      return firstLine.length > 86 ? `${firstLine.slice(0, 85)}…` : firstLine;
    }
    default:
      return '';
  }
}

/** Search-safe one-line description for screen readers. */
export function itemAccessibleSummary(item) {
  return `${ITEM_TYPES[item.type].label}: ${itemTitle(item)}. ${itemSubtitle(item)}`;
}
