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
  { kind: 'token', pattern: /\bauthorization["'\\]*\s*[:=]\s*["'\\]*(?:basic|digest)\s+[^\s"'\\]{6,}/gi },
  { kind: 'hash', pattern: /\{(?:PBKDF2|S?SHA|BCRYPT|SCRYPT|ARGON2|CRYPT)[\w-]*\}[\w+/=:$.,-]{16,}/gi },
  { kind: 'hash', pattern: /\$2[aby]\$\d\d\$[\w./]{53}/g },
  { kind: 'ssn', pattern: /\b(?!000|666|9\d\d)\d{3}-(?!00)\d\d-(?!0000)\d{4}\b/g }
];

// A Cookie header inside a line of text: every cookie in it goes.
const COOKIE_LINE = /\b(?:set-)?cookie["'\\]*\s*:[^\r\n]+/gi;

// What the field is called, when its value gives nothing away. The same names
// are looked for as keys and inside text, so the two cannot drift apart.
const SECRET_NAMES = {
  password: '(?:(?:user|new|old|current|confirm|unicode)[_-]?)?(?:password|passwd|pwd|passphrase)',
  token: '(?:access|refresh|id|session|sso|o?auth)[_-]?token|authorization|(?:set-)?cookie|iplanetdirectorypro|client[_-]?assertion',
  key: '(?:client[_-]?)?secret|(?:x-)?api[_-]?(?:key|secret)|private[_-]?key|shared[_-]?secret',
  ssn: 'ssn|social[_-]?security(?:[_-]?number)?'
};
const SECRET_FIELDS = Object.entries(SECRET_NAMES).map(([kind, names]) => ({ kind, name: new RegExp(`(?:^|[^a-z0-9])(?:${names})$`, 'i') }));

// name=value or "name": "value" inside a line of text. The value needs a digit
// or a symbol, so "password: required" is left alone.
const SECRET_NAME_IN_TEXT = new RegExp(`(${Object.values(SECRET_NAMES).join('|')})(["'\\\\]*\\s*[=:]\\s*["'\\\\]*)`, 'gi');
const VALUE_IN_TEXT = /[^\s"'\\,&;}]*/y;
const OPENING_QUOTE = /[=:]\s*(\\*)(["'])$/; // escaped when JSON is logged inside a string
const MAX_QUOTED = 1000; // a quote without an end within this is read as unquoted
const LOOKS_SECRET = /[\d!@#$%^*+]/;
const MIN_VALUE_LENGTH = 6;

// Only a whole placeholder counts: "hidden" is one, "hidden4Now" is a password.
const ALREADY_MASKED = /^(?:[*•#xX.\-\s]*|redacted|masked|hidden|removed|protected|\[(?:redacted|masked|hidden|removed|protected)[a-z ]{0,30}\]|null|undefined|true|false)$/i;
const REFERENCE = /^&\{[\w.-]+\}$/; // names a secret kept elsewhere, such as &{esv.my.secret}
const MAX_DEPTH = 100; // deeper than any log entry
const TOO_DEEP = '[masked nested value]';

const isHarmless = (text) => ALREADY_MASKED.test(text) || REFERENCE.test(text);

// adminPassword -> admin_Password, LDAPPassword -> LDAP_Password
const splitWords = (name) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').replace(/([A-Z])([A-Z][a-z])/g, '$1_$2');

/** Whether a word starts here: after a separator, or at a capital as in adminPassword. */
function startsWord(text, at) {
  const before = text[at - 1] || '';
  if (!/[a-z0-9]/i.test(before)) return true;
  return /[A-Z]/.test(text[at]) && (!/[A-Z]/.test(before) || /[a-z]/.test(text[at + 1] || ''));
}

function fieldKind(name) {
  const field = SECRET_FIELDS.find((entry) => entry.name.test(name) || entry.name.test(splitWords(name)));
  return field ? field.kind : null;
}

function maskText(text, found) {
  let masked = text;
  for (const { kind, pattern } of SECRET_PATTERNS) {
    masked = masked.replace(pattern, () => { found(kind); return `[masked ${kind}]`; });
  }
  masked = masked.replace(COOKIE_LINE, (line) => {
    if (!line.includes('=') || !/\d/.test(line)) return line;
    found('token');
    return '[masked token]';
  });
  return maskAssignments(masked, found);
}

// Where a quoted value ends: at the same quote, escaped as often as the first.
// -1 when it is not closed on the same line.
function closingQuote(text, start, escapes, quote) {
  const limit = Math.min(text.length, start + MAX_QUOTED);
  for (let at = start, slashes = 0; at < limit; at++) {
    const character = text[at];
    if (character === '\n' || character === '\r') return -1;
    if (character === quote && (escapes ? slashes === escapes : slashes % 2 === 0)) return at - escapes;
    slashes = character === '\\' ? slashes + 1 : 0;
  }
  return -1;
}

// Looks at every name, also one inside a value that turned out harmless. The
// extent of a value is worked out once however many names it holds, which
// keeps long repetitive lines quick.
function maskAssignments(text, found) {
  let result = '';
  let copied = 0;
  let valueEnd = -1;
  let lastTelling = -1; // where the value last has a digit or symbol
  SECRET_NAME_IN_TEXT.lastIndex = 0;
  for (let match; (match = SECRET_NAME_IN_TEXT.exec(text));) {
    if (!startsWord(text, match.index)) {
      SECRET_NAME_IN_TEXT.lastIndex = match.index + 1;
      continue;
    }
    const start = SECRET_NAME_IN_TEXT.lastIndex;
    if (start >= valueEnd) {
      const opening = OPENING_QUOTE.exec(match[2]);
      valueEnd = opening ? closingQuote(text, start, opening[1].length, opening[2]) : -1;
      if (valueEnd < 0) {
        VALUE_IN_TEXT.lastIndex = start;
        valueEnd = start + VALUE_IN_TEXT.exec(text)[0].length;
      }
      lastTelling = valueEnd - 1;
      while (lastTelling >= start && !LOOKS_SECRET.test(text[lastTelling])) lastTelling--;
    }
    if (valueEnd - start < MIN_VALUE_LENGTH || lastTelling < start || isHarmless(text.slice(start, valueEnd))) continue;
    const kind = fieldKind(match[1]);
    found(kind);
    result += `${text.slice(copied, start)}[masked ${kind}]`;
    copied = valueEnd;
    SECRET_NAME_IN_TEXT.lastIndex = valueEnd;
  }
  return result + text.slice(copied);
}

/**
 * JSON logged as a string is read as JSON, then searched as text like any
 * other string: that also covers what parsing hides, such as a repeated key.
 */
function maskString(text, path, note, depth) {
  const found = (kind) => note(kind, path);
  const plain = maskText(text, found);
  if (/^\s*[{[]/.test(text)) {
    try {
      const parsed = JSON.parse(text);
      const before = JSON.stringify(parsed);
      const after = JSON.stringify(walk(parsed, path, note, depth + 1));
      if (after !== before) return maskText(after, found);
    } catch { /* not JSON, or nested too deeply to read as such */ }
  }
  return plain;
}

/** Everything under a field whose name says it is secret, whatever its shape. */
function maskField(value, kind, path, note, depth) {
  if (value === null || value === undefined || typeof value === 'boolean') return value;
  if (typeof value === 'object') {
    if (depth > MAX_DEPTH) return TOO_DEEP;
    // Encrypted by IDM: nothing to raise a flag about, and still not for export.
    if (value.$crypto) return '[masked encrypted value]';
    if (Array.isArray(value)) return value.map((item) => maskField(item, kind, path, note, depth + 1));
    return Object.fromEntries(Object.entries(value).map(([name, item]) => [name, maskField(item, kind, `${path}.${name}`, note, depth + 1)]));
  }
  const text = String(value);
  if (isHarmless(text)) return value;
  // A hash under "password" is a hash, not a password.
  let actual = kind;
  maskText(text, (found) => { if (found === 'hash') actual = 'hash'; });
  note(actual, path);
  return `[masked ${actual}]`;
}

function walk(value, path, note, depth) {
  if (depth > MAX_DEPTH && (typeof value === 'string' || (value && typeof value === 'object'))) return TOO_DEEP;
  if (typeof value === 'string') return maskString(value, path, note, depth);
  if (!value || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => walk(item, path, note, depth + 1));
  return Object.fromEntries(Object.entries(value).map(([name, item]) => {
    const itemPath = path ? `${path}.${name}` : name;
    const kind = fieldKind(name);
    return [name, kind ? maskField(item, kind, itemPath, note, depth + 1) : walk(item, itemPath, note, depth + 1)];
  }));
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
