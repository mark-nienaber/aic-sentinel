/**
 * The name this installation gives itself when it asks a tenant for logs.
 *
 * The tenant audits those requests, and the viewer hides its own. Anyone who
 * can read the log can read the name too, so a fixed one, however random,
 * could be copied to hide someone else's requests. Each request is therefore
 * named with the time it was made and a signature over that time. The key
 * never leaves this machine, and a copied name stops working within a minute.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const KEY_PATTERN = /^[0-9a-f]{64}$/;
const NAME_PATTERN = /^aic-sentinel\/(\d{13})-([0-9a-f]{16})-([0-9a-f]{64})$/;
const VALID_MS = 60_000; // covers a slow request and clocks that differ a little
let key = crypto.randomBytes(32).toString('hex');

/** Keep the same key across restarts, so earlier requests are still recognised. */
function rememberIdentity(filePath) {
  try {
    const saved = fs.readFileSync(filePath, 'utf8').trim();
    if (KEY_PATTERN.test(saved)) {
      key = saved;
      return;
    }
  } catch { /* not saved yet */ }
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(filePath, key + '\n', { mode: 0o600 });
  } catch { /* the key then lasts until the next restart */ }
}

const sign = (time, nonce) => crypto.createHmac('sha256', key).update(`${time}-${nonce}`).digest('hex');

/** A new name for one request. */
function userAgent(now = Date.now()) {
  const nonce = crypto.randomBytes(8).toString('hex');
  return `aic-sentinel/${now}-${nonce}-${sign(now, nonce)}`;
}

/** Whether this installation made the request that was logged with this name at this time. */
function isOwnUserAgent(name, loggedAt) {
  const [, time, nonce, signature] = NAME_PATTERN.exec(String(name || '')) || [];
  if (!signature || !(Math.abs(Date.parse(loggedAt) - Number(time)) <= VALID_MS)) return false;
  return crypto.timingSafeEqual(Buffer.from(signature, 'hex'), Buffer.from(sign(time, nonce), 'hex'));
}

module.exports = { rememberIdentity, userAgent, isOwnUserAgent };
