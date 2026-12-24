const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { rememberIdentity, userAgent } = require('../../src/api/clientIdentity');

test('an installation keeps a random name across restarts, and replaces a damaged one', (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-identity-'));
  t.after(() => fs.rmSync(directory, { recursive: true }));
  const file = path.join(directory, 'config', 'client-id');

  rememberIdentity(file);
  const name = userAgent();
  assert.match(name, /^aic-sentinel\/[0-9a-f]{32}$/);
  assert.equal(name, `aic-sentinel/${fs.readFileSync(file, 'utf8').trim()}`);

  fs.writeFileSync(file, 'ab'.repeat(16));
  rememberIdentity(file);
  assert.equal(userAgent(), `aic-sentinel/${'ab'.repeat(16)}`);

  fs.writeFileSync(file, 'aic-sentinel');
  rememberIdentity(file);
  assert.match(userAgent(), /^aic-sentinel\/[0-9a-f]{32}$/);
});
