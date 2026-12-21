/**
 * Password strength estimation for the vault.
 *
 * The random password/passphrase generator was removed for now, but the
 * strength meter (editor fields, master password creation/change) still uses
 * these functions. The EFF word list stays so passphrase-style master
 * passwords continue to be scored accurately.
 */
import { WORDS } from './words.js';

const WORD_SET = new Set(WORDS);
const LOG2_WORDLIST = Math.log2(WORDS.length); // ~12.925 bits per word

/** Common passwords and stems that should never be accepted for a vault. */
const COMMON_STEMS = [
  'password', 'passw0rd', 'p@ssword', 'pass', 'passcode', 'passphrase',
  'qwerty', 'qwertyuiop', 'asdfgh', 'asdfghjkl', 'zxcvbn', 'zxcvbnm',
  'letmein', 'welcome', 'admin', 'administrator', 'root', 'login', 'user',
  'iloveyou', 'monkey', 'dragon', 'football', 'baseball', 'soccer', 'hockey',
  'sunshine', 'princess', 'superman', 'batman', 'trustno1', 'shadow', 'master',
  'changeme', 'secret', 'default', 'abc123', 'abcd1234', 'test1234',
  'google', 'facebook', 'instagram', 'twitter', 'linkedin', 'github', 'apple',
  'correcthorsebatterystaple', 'thisisapassword', 'mypassword', 'mysecret',
  'opensesame', 'letmein123', 'welcome123', 'qwerty123', 'password123',
];

const KEYBOARD_SEQUENCES = [
  'qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890', '0987654321',
  'abcdefghijklmnopqrstuvwxyz',
];

/**
 * Heuristic strength estimate. Not a substitute for a password manager's
 * offline audit, but good enough to guide master-password choices.
 * @returns {{bits: number, score: 0|1|2|3|4, label: string, feedback: string}}
 */
export function scorePassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return { bits: 0, score: 0, label: 'Empty', feedback: 'Enter a master password.' };
  }
  if ([...password].length > 512) {
    return {
      bits: 256,
      score: 4,
      label: 'Very strong',
      feedback: 'Long passphrase — just make sure you can remember it exactly.',
    };
  }

  const length = [...password].length;
  const normalized = password.toLowerCase();
  let bits = 0;
  let feedback = '';

  // Diceware-style passphrases made only from our wordlist: estimate by words.
  // A single optional trailing digit (e.g. "Abacus7-Abdomen-...") is counted too.
  const parts = normalized.split(/[ ._-]+/).filter(Boolean);
  const passphraseBases = parts.map((part) => part.replace(/\d$/, ''));
  const isWordPassphrase =
    parts.length >= 3 &&
    parts.every((part) => /^[a-z]+\d?$/.test(part)) &&
    passphraseBases.every((word) => WORD_SET.has(word)) &&
    parts.filter((part) => /\d$/.test(part)).length <= 1;
  if (isWordPassphrase) {
    const hasDigit = parts.some((part) => /\d$/.test(part));
    bits = parts.length * LOG2_WORDLIST + (hasDigit ? Math.log2(10 * parts.length) : 0);
    feedback = `${parts.length} dictionary words. Add another word for more safety.`;
  } else {
    let charPool = 0;
    if (/[a-z]/.test(password)) charPool += 26;
    if (/[A-Z]/.test(password)) charPool += 26;
    if (/[0-9]/.test(password)) charPool += 10;
    if (/[^a-zA-Z0-9]/.test(password)) charPool += 33;
    const unique = new Set(password).size;
    if (unique <= 1) {
      charPool = 1;
    }
    bits = charPool > 1 ? length * Math.log2(charPool) : 0;
    if (unique <= 4) bits = Math.min(bits, 22);
    feedback = 'Mix upper and lower case, numbers, and symbols, or use a longer passphrase.';
  }

  // Penalize known weak choices regardless of character counting.
  const rawKey = normalized.replace(/[^a-z0-9]/g, '');
  const deLeeted = normalized
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/@/g, 'a')
    .replace(/\$/g, 's')
    .replace(/[^a-z0-9]/g, '');
  const stems = new Set([rawKey, deLeeted]);
  for (const value of [rawKey, deLeeted]) {
    const withoutTrailingDigits = value.replace(/[0-9]+$/g, '');
    stems.add(withoutTrailingDigits);
  }
  const isCommon = [...stems].some(
    (candidate) =>
      candidate.length >= 4 &&
      (COMMON_STEMS.includes(candidate) ||
        COMMON_STEMS.some(
          (common) => common.length >= 6 && candidate.startsWith(common) && candidate.length - common.length <= 2,
        )),
  );
  const sequencesToCheck = [rawKey, deLeeted].flatMap((value) => [
    value,
    value.replace(/[0-9]+$/g, ''),
  ]);
  const isSequence = sequencesToCheck.some(
    (value) =>
      value.length >= 4 &&
      KEYBOARD_SEQUENCES.some(
        (seq) =>
          value === seq ||
          value === [...seq].reverse().join('') ||
          (value.length >= 6 && (seq.startsWith(value) || seq.endsWith(value))),
      ),
  );
  const repeated = /^(.)\1+$/.test(password);
  const allDigits = /^[0-9]+$/.test(password);
  const isYear = /^(19|20)\d{2}$/.test(normalized);

  if (repeated) {
    bits = 8;
    feedback = 'This is a single repeated character.';
  } else if (allDigits && length < 16) {
    bits = Math.min(bits, length < 10 ? 20 : 38);
    feedback = 'Digits alone are easy to guess. Add words or mixed characters.';
  } else if (isCommon) {
    bits = Math.min(bits, 22);
    feedback = 'This is a common password pattern. Choose something less predictable.';
  } else if (isSequence) {
    bits = Math.min(bits, 24);
    feedback = 'Keyboard or number sequences are easy to guess.';
  } else if (isYear) {
    bits = Math.min(bits, 14);
    feedback = 'A year is not a strong password.';
  }

  let score;
  let label;
  if (bits < 28) {
    score = 0;
    label = 'Very weak';
  } else if (bits < 50) {
    score = 1;
    label = 'Weak';
  } else if (bits < 70) {
    score = 2;
    label = 'Fair';
  } else if (bits < 90) {
    score = 3;
    label = 'Good';
  } else {
    score = 4;
    label = 'Strong';
  }

  if (score >= 3 && !feedback) {
    feedback = 'A strong choice. Keep it unique to VaultKeys.';
  } else if (score >= 3) {
    feedback = 'Strong. Make sure it is unique to VaultKeys and not used anywhere else.';
  } else if (score === 2) {
    feedback = `${feedback} Add a word or a few characters to make it stronger.`;
  }

  return { bits: Math.round(bits), score, label, feedback };
}

export const MASTER_PASSWORD_MIN_LENGTH = 12;

/**
 * Validate a master password for new vaults / password changes.
 * @returns {{ok: boolean, reasons: string[], ...strength}}
 */
export function validateMasterPassword(password) {
  const strength = scorePassword(password);
  const reasons = [];
  if (typeof password !== 'string' || password.length < MASTER_PASSWORD_MIN_LENGTH) {
    reasons.push(`Use at least ${MASTER_PASSWORD_MIN_LENGTH} characters.`);
  }
  if (typeof password === 'string' && password.length > 512) {
    reasons.push('Use 512 characters or fewer.');
  }
  if (strength.score < 2) {
    reasons.push('This password is too easy to guess. Try a longer passphrase or a mix of characters.');
  }
  return { ok: reasons.length === 0, reasons, ...strength };
}
