/**
 * The name this installation gives itself when it asks a tenant for logs.
 *
 * The tenant audits those requests, and the viewer hides its own. The name
 * therefore carries a random part only this installation knows: a fixed name
 * would let anyone hide their log requests from Sentinel by borrowing it.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const TOKEN_PATTERN = /^[0-9a-f]{32}$/;
let token = crypto.randomBytes(16).toString('hex');

/** Keep the same name across restarts, so earlier requests are still recognised. */
function rememberIdentity(filePath) {
  try {
    const saved = fs.readFileSync(filePath, 'utf8').trim();
    if (TOKEN_PATTERN.test(saved)) {
      token = saved;
      return;
    }
  } catch { /* not saved yet */ }
  try {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(filePath, token + '\n', { mode: 0o600 });
  } catch { /* the name then lasts until the next restart */ }
}

function userAgent() {
  return `aic-sentinel/${token}`;
}

module.exports = { rememberIdentity, userAgent };
