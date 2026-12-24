const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { rememberIdentity, userAgent, isOwnUserAgent } = require('../../src/api/clientIdentity');

const NOW = Date.parse('2026-12-24T10:00:00Z');
const at = (ms) => new Date(NOW + ms).toISOString();

test('a request is recognised around the time it was made, and its name is no use later', () => {
  const name = userAgent(NOW);

  assert.equal(isOwnUserAgent(name, at(2000)), true);
  assert.equal(isOwnUserAgent(name, at(5 * 60_000)), false);
  assert.equal(isOwnUserAgent(name, undefined), false);
  assert.notEqual(userAgent(NOW), name, 'every request has its own name');
});

test('a changed time or signature is not recognised', () => {
  const name = userAgent(NOW);

  assert.equal(isOwnUserAgent(name.replace(String(NOW), String(NOW + 300_000)), at(300_000)), false);
  assert.equal(isOwnUserAgent(name.slice(0, -64) + '0'.repeat(64), at(0)), false);
  assert.equal(isOwnUserAgent('aic-sentinel', at(0)), false);
});

test('the key is kept across restarts, never sent, and replaced if damaged', (t) => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-identity-'));
  t.after(() => fs.rmSync(directory, { recursive: true }));
  const file = path.join(directory, 'config', 'client-key');

  rememberIdentity(file);
  const saved = fs.readFileSync(file, 'utf8').trim();
  const name = userAgent(NOW);
  assert.match(saved, /^[0-9a-f]{64}$/);
  assert.equal(name.includes(saved), false);

  rememberIdentity(file);
  assert.equal(isOwnUserAgent(name, at(0)), true);

  fs.writeFileSync(file, 'ab'.repeat(32));
  rememberIdentity(file);
  assert.equal(isOwnUserAgent(name, at(0)), false, 'another installation has another key');

  fs.writeFileSync(file, 'damaged');
  rememberIdentity(file);
  assert.match(fs.readFileSync(file, 'utf8'), /^[0-9a-f]{64}\n$/);
});

test('a name accounts for one log entry; the same entry fetched again is still recognised', () => {
  const name = userAgent(NOW);

  assert.equal(isOwnUserAgent(name, at(500), 'entry-1'), true);
  assert.equal(isOwnUserAgent(name, at(900), 'entry-2'), false, 'copied at once');
  assert.equal(isOwnUserAgent(name, at(500), 'entry-1'), true);
});

test('a copy seen before the original loses its claim once the original is seen', () => {
  const now = Date.parse('2026-12-24T10:00:00Z');
  const name = userAgent(now);
  const original = ['2026-12-24T10:00:01Z', 'original'];
  const copy = ['2026-12-24T10:00:30Z', 'copy'];
  isOwnUserAgent(name, ...copy);
  assert.equal(isOwnUserAgent(name, ...original), true);
  assert.equal(isOwnUserAgent(name, ...copy), false);
});
