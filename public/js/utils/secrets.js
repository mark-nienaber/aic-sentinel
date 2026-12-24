/**
 * Secrets and personal data that should not be in a log: finding them, and
 * masking them on the way out. Used by the server to flag entries and by the
 * browser to mask exports. Neither ever reports the value itself.
 */
const SECRET_KINDS = {
  password: { label: 'a password', severity: 'high' },
  token: { label: 'a token', severity: 'high' },
  key: { label: 'a secret or key', severity: 'high' },
  ssn: { label: 'a social security number', severity: 'high' },
  hash: { label: 'a password hash', severity: 'medium' }
};

// What the text itself looks like, wherever it is.
const SECRET_PATTERNS = [
  { kind: 'key', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g },
  { kind: 'token', pattern: /\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]*/g },
  { kind: 'token', pattern: /\bBearer\s+[\w.~+/-]{20,}=*/gi },
  { kind: 'hash', pattern: /\{(?:PBKDF2|S?SHA|BCRYPT|SCRYPT|ARGON2|CRYPT)[\w-]*\}[\w+/=:$.,-]{16,}/gi },
  { kind: 'hash', pattern: /\$2[aby]\$\d\d\$[\w./]{53}/g },
  { kind: 'ssn', pattern: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d\d-(?!0000)\d{4}\b/g }
];

// What the field is called, when its value gives nothing away.
const SECRET_FIELDS = [
  { kind: 'password', name: /^(?:user|new|old|current)?_?-?(?:password|passwd|pwd|passphrase)$/i },
  { kind: 'token', name: /^(?:access|refresh|id|session|sso|auth)[_-]?token$|^(?:authorization|cookie|set-cookie|iplanetdirectorypro|client_assertion)$/i },
  { kind: 'key', name: /^(?:client[_-]?secret|secret|api[_-]?(?:key|secret)|x-api-(?:key|secret)|private[_-]?key|shared[_-]?secret)$/i },
  { kind: 'ssn', name: /^(?:ssn|social[_-]?security(?:[_-]?number)?)$/i }
];

// name=value or "name": "value" inside a line of text. The value needs a digit
// or a symbol, so "password: required" is left alone.
const SECRET_ASSIGNMENT = /\b(password|passwd|pwd|passphrase|client_?secret|api_?key|api_?secret|access_token|refresh_token|id_token|ssn)(["'\\]*\s*[=:]\s*["'\\]*)(?=[^\s"'\\,&;}]*[\d!@#$%^*+])([^\s"'\\,&;}]{6,})/gi;

const ALREADY_MASKED = /^(?:[*•#xX.\-\s]+|\[?(?:redacted|masked|hidden|removed|protected)[^\]]*\]?|null|undefined|true|false)?$/i;
const MAX_DEPTH = 100; // deeper than any log entry, so nothing goes out unmasked

function fieldKind(name) {
  const field = SECRET_FIELDS.find((entry) => entry.name.test(name));
  return field ? field.kind : null;
}

function maskText(text, found) {
  let masked = text;
  for (const { kind, pattern } of SECRET_PATTERNS) {
    masked = masked.replace(pattern, () => { found(kind); return `[masked ${kind}]`; });
  }
  return masked.replace(SECRET_ASSIGNMENT, (whole, name, separator, value) => {
    if (ALREADY_MASKED.test(value) || value.startsWith('[masked')) return whole;
    const kind = fieldKind(name.replace(/^(client|api)(secret|key)$/i, '$1_$2')) || 'key';
    found(kind);
    return `${name}${separator}[masked ${kind}]`;
  });
}

function walk(value, path, note, depth) {
  if (typeof value === 'string') return maskText(value, (kind) => note(kind, path));
  if (!value || typeof value !== 'object' || depth > MAX_DEPTH) return value;
  if (Array.isArray(value)) return value.map((item) => walk(item, path, note, depth + 1));
  const copy = {};
  for (const [name, item] of Object.entries(value)) {
    const itemPath = path ? `${path}.${name}` : name;
    const kind = fieldKind(name);
    const text = Array.isArray(item) && item.length === 1 ? item[0] : item;
    if (kind && typeof text === 'string' && !ALREADY_MASKED.test(text)) {
      // A hash under "password" is a hash, not a password.
      let actual = kind;
      maskText(text, (found) => { if (found === 'hash') actual = 'hash'; });
      note(actual, itemPath);
      copy[name] = `[masked ${actual}]`;
    } else {
      copy[name] = walk(item, itemPath, note, depth + 1);
    }
  }
  return copy;
}

/** What a payload gives away: [{ kind, label, severity, path }], one per kind. */
function findSecrets(value) {
  const found = new Map();
  walk(value, '', (kind, path) => {
    if (!found.has(kind)) found.set(kind, { kind, ...SECRET_KINDS[kind], path });
  }, 0);
  return [...found.values()];
}

/** A copy of a payload or a string with every secret replaced by "[masked …]". */
function maskSecrets(value) {
  return walk(value, '', () => {}, 0);
}

if (typeof module !== 'undefined') {
  module.exports = { findSecrets, maskSecrets };
}
