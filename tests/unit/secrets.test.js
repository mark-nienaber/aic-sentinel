const test = require('node:test');
const assert = require('node:assert/strict');
const { findSecrets, maskSecrets } = require('../../public/js/utils/secrets');

const kinds = (value) => findSecrets(value).map((secret) => secret.kind).sort();
const JWT = `eyJ${'a'.repeat(20)}.eyJ${'b'.repeat(20)}.${'c'.repeat(20)}`;
const HASH = `{PBKDF2-HMAC-SHA256}10000:${'aB3'.repeat(20)}`;

test('secrets are found by what they look like and by what their field is called', () => {
  assert.deepEqual(kinds({ message: `token was ${JWT}` }), ['token']);
  assert.deepEqual(kinds({ detail: { client_secret: 'abc123xyz' } }), ['key']);
  assert.deepEqual(kinds({ http: { headers: { authorization: ['Basic dXNlcjpwYXNz'] } } }), ['token']);
  assert.deepEqual(kinds({ message: 'ssn is 123-45-6789' }), ['ssn']);
  assert.deepEqual(kinds({ message: 'login with password=Hunter2! failed' }), ['password']);
});

test('a hash under a password field is reported as a hash, with where it is but not what it is', () => {
  const [secret] = findSecrets({ targetObject: { password: HASH } });

  assert.deepEqual([secret.kind, secret.severity, secret.path], ['hash', 'medium', 'targetObject.password']);
  assert.doesNotMatch(JSON.stringify(secret), /aB3aB3/);
});

test('ordinary log content is not mistaken for a secret', () => {
  assert.deepEqual(findSecrets({
    transactionId: 'cf2a721c-9cec-4224-bdd1-3a33e1f8ed56/0', trackingIds: ['6e937e64-7fec-4a38-afaa-8321d91728f5-381079'],
    message: 'password: required', token_type: 'Bearer', passwordChanged: true, changedFields: ['/password'],
    response: { detail: { reason: 'Password policy failed' } }, password: '********', secret: '[REDACTED]'
  }), []);
});

test('masking replaces only the secrets and leaves the original alone', () => {
  const original = { user: 'jane', targetObject: { password: HASH }, note: `Bearer ${'x1'.repeat(15)} sent`, list: ['a', JWT] };
  const masked = maskSecrets(original);

  assert.deepEqual(masked, { user: 'jane', targetObject: { password: '[masked hash]' }, note: '[masked token] sent', list: ['a', '[masked token]'] });
  assert.equal(original.targetObject.password, HASH);
  assert.deepEqual(findSecrets(masked), []);
});

test('a secret is masked however deeply it is nested', () => {
  let nested = { password: 'Hunter2!' };
  for (let depth = 0; depth < 30; depth++) nested = { nested };

  assert.doesNotMatch(JSON.stringify(maskSecrets(nested)), /Hunter2/);
});
