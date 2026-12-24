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

test('every secret field is masked as a key, in a line of text and in JSON logged as text', () => {
  const names = ['password', 'userPassword', 'new_password', 'old-password', 'unicodePwd', 'passphrase', 'client_secret', 'clientSecret', 'secret',
    'api_key', 'x-api-secret', 'private-key', 'sharedSecret', 'access_token', 'refreshToken', 'session_token', 'authorization', 'iPlanetDirectoryPro', 'ssn'];
  const value = 'Zq81-value';
  for (const name of names) {
    for (const form of [{ [name]: value }, `${name}=${value}`, `x: ${name}: ${value} sent`, `{"${name}":"${value}"}`, `body {"${name}": "${value}"} sent`]) {
      assert.doesNotMatch(JSON.stringify(maskSecrets(form)), /Zq81/, `${name} in ${JSON.stringify(form)}`);
      assert.equal(findSecrets(form).length, 1, `${name} in ${JSON.stringify(form)}`);
    }
  }
});

test('a secret field is masked whatever its shape', () => {
  assert.deepEqual(maskSecrets({ password: ['one-1', 'two-2'], pwd: 12345678, secret: { current: 'abc', enabled: true, old: null } }), {
    password: ['[masked password]', '[masked password]'], pwd: '[masked password]', secret: { current: '[masked key]', enabled: true, old: null }
  });
});

test('only a whole placeholder counts as already masked', () => {
  for (const password of ['hidden4Now', 'masked-Man', 'redacted1', '[hidden']) assert.notEqual(maskSecrets({ password }).password, password);
  for (const password of ['hidden', '[REDACTED]', '[masked password]', '****', '&{esv.my.secret}']) assert.equal(maskSecrets({ password }).password, password);
});

test('authorization and cookie headers in text are masked whole', () => {
  const text = 'Authorization: Basic dXNlcjpwYXNzMQ==\nCookie: theme=dark; amlbcookie=01; sid=Zq81abc';
  assert.doesNotMatch(maskSecrets(text), /dXNl|Zq81|amlb/);
});

test('a value IDM encrypted is masked but raises no flag', () => {
  const value = { password: { $crypto: { type: 'x-simple-encryption', value: { data: 'c2VjcmV0MQ==' } } } };
  assert.deepEqual(findSecrets(value), []);
  assert.doesNotMatch(JSON.stringify(maskSecrets(value)), /c2Vj/);
});

test('a long hostile line does not hold up the viewer', () => {
  const started = Date.now();
  for (const text of ['cookie:', 'password=', 'api-', 'eyJ', 'authorization: basic ', 'cookie: \\']) maskSecrets(text.repeat(30_000));
  assert.ok(Date.now() - started < 2000);
});

test('a secret is found where parsing or an earlier name would hide it', () => {
  const deep = `${'['.repeat(20_000)}"password=Zq81-value"${']'.repeat(20_000)}`;
  for (const text of ['{"password":"Zq81-value","password":"hidden"}', '{"db_password":"Zq81-value"}', 'password:client_secret:"Zq81-value"', deep]) {
    assert.doesNotMatch(maskSecrets(text), /Zq81/, text.slice(0, 60));
    assert.ok(findSecrets({ message: text }).length > 0, text.slice(0, 60));
  }
  assert.equal(maskSecrets({ db_password: 'Zq81-value' }).db_password, '[masked password]');
});

test('a quoted value is masked whole, also when a repeated key hides it from the JSON', () => {
  const text = '{"password":"ab,Secret123","password":null}';
  assert.ok(!maskSecrets(text).includes('Secret123'));
  assert.equal(maskSecrets('login password="a;b}c&9xyz" ok'), 'login password="[masked password]" ok');
  assert.equal(maskSecrets('"password":"", "count":"1234567"'), '"password":"", "count":"1234567"');
});

test('a quoted passphrase is masked to its closing quote, also in escaped JSON inside a line', () => {
  assert.equal(maskSecrets('login password="correct horse 7 battery" ok'), 'login password="[masked password]" ok');
  assert.equal(maskSecrets(String.raw`body: {\"password\":\"my long pass 1234\",\"user\":\"jane\"}`), String.raw`body: {\"password\":\"[masked password]\",\"user\":\"jane\"}`);
  assert.ok(!maskSecrets(String.raw`x "password":"one\"two 345 six" y`).includes('345'));
  assert.ok(!maskSecrets(String.raw`x {\"password\":\"one\\\"two 345 six\"} y`).includes('345'));
  assert.equal(maskSecrets('password="unclosed1 and the rest of the line'), 'password="[masked password]');
  assert.equal(maskSecrets('password="a;b}c&9xyz\nnext line'), 'password="[masked password]\nnext line');
  assert.equal(maskSecrets(`password="${'ab, c;'.repeat(400)}9" ok`), 'password="[masked password]" ok');
  assert.equal(maskSecrets('"password":"", "count":"1234567"'), '"password":"", "count":"1234567"');
});

test('many unclosed quotes do not slow masking down', () => {
  const started = Date.now();
  maskSecrets('password="a '.repeat(20000));
  maskSecrets(`password="${'secret=\\'.repeat(20000)}`);
  maskSecrets('password="' + '\\'.repeat(200000));
  assert.ok(Date.now() - started < 2000);
});

test('names written as one word with capitals are recognised, as fields and in text', () => {
  for (const name of ['adminPassword', 'bindPassword', 'dbPassword', 'LDAPPassword', 'oauthToken', 'myClientSecret', 'iPlanetDirectoryPro']) {
    assert.ok(!JSON.stringify(maskSecrets({ [name]: 'abc123def' })).includes('abc123def'), `field ${name}`);
    assert.ok(!maskSecrets(`login ${name}=abc123def ok`).includes('abc123def'), `text ${name}`);
  }
  assert.deepEqual(maskSecrets({ passwordChanged: 'abc123def', validToken: 'abc123def' }), { passwordChanged: 'abc123def', validToken: 'abc123def' });
  assert.equal(maskSecrets('compassword=abc123def'), 'compassword=abc123def');
});

test('a whole row is masked, also where a risk or the actor quotes the log', () => {
  const row = { message: 'm', logger: 'access', risks: [{ id: 'x', reason: 'POST /esv?api_key=abc123def456' }], actor: { name: 'a', evidence: 'token Bearer abcdefghijklmnopqrstuvwxyz' }, payload: { a: 1 } };
  const text = JSON.stringify(maskSecrets(row));
  assert.ok(!text.includes('abc123def456') && !text.includes('abcdefghijklmnopqrstuvwxyz'));
});
