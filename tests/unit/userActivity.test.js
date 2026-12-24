const test = require('node:test');
const assert = require('node:assert/strict');
const { buildUserActivity, traceUser } = require('../../src/logs/userActivity');

const ID = '4925a738-48c8-4862-8a87-225d1bf58527';
const ADMIN = '99999999-48c8-4862-8a87-225d1bf58527';
const WHO = { names: ['jane.doe'], ids: [ID] };
let count = 0;
const at = (ms) => new Date(Date.parse('2026-12-24T10:00:00Z') + ms).toISOString();
const entry = (ms, source, payload) => ({ timestamp: at(ms), source, type: 'application/json', payload: { _id: `u-${++count}`, transactionId: `txn-${ms}/0`, ...payload } });
const AM_ID = `id=${ID},ou=user,o=alpha,ou=services,ou=am-config`;
const signIn = (ms, result, extra = {}) => entry(ms, 'am-authentication', {
  eventName: 'AM-TREE-LOGIN-COMPLETED', principal: ['jane.doe'], result, realm: '/alpha', entries: [{ info: { treeName: 'Login', ipAddress: '203.0.113.5' } }],
  ...(result === 'SUCCESSFUL' && { userId: AM_ID }), ...extra
});
const node = (ms, name, outcome) => entry(ms, 'am-authentication', { eventName: 'AM-NODE-LOGIN-COMPLETED', principal: ['jane.doe'], entries: [{ info: { treeName: 'Login', displayName: name, nodeOutcome: outcome } }] });
const change = (ms, operation, changedFields, extra = {}) => entry(ms, 'idm-activity', { eventName: 'activity', operation, objectId: `managed/alpha_user/${ID}`, userId: ADMIN, status: 'SUCCESS', changedFields, ...extra });
const recon = (ms, extra) => entry(ms, 'idm-recon', { eventName: 'recon', entryType: 'entry', reconId: 'recon-1', mapping: 'hr_user', userId: ADMIN, ...extra });

test('sign-ins, account changes and recons read as one list, oldest first', () => {
  const activity = buildUserActivity(WHO, [
    recon(5000, { situation: 'CONFIRMED', action: 'UPDATE', status: 'SUCCESS', targetObjectId: `managed/alpha_user/${ID}` }),
    signIn(3000, 'SUCCESSFUL'),
    change(1000, 'CREATE', ['/mail', '/password'], { passwordChanged: true }),
    change(4000, 'PATCH', ['/password'], { passwordChanged: true }), change(4500, 'UPDATE', ['/givenName'])
  ]);

  assert.deepEqual(activity.steps.map((step) => [step.title, step.detail, step.by]), [
    ['Account created', '', ADMIN], ['Signed in', 'Login', ''], ['Password changed', 'password', ADMIN], ['Account changed', 'givenName', ADMIN],
    ['Recon compared the account', 'CONFIRMED, UPDATE in hr_user', '']
  ]);
  assert.deepEqual(activity.totals, { signIns: 1, failedSignIns: 0, accountChanges: 3, recons: 1, requests: 0 });
  assert.deepEqual(activity.addresses, ['203.0.113.5']);
});

test('a failed sign-in says where it stopped, and repeats fold into one with the risk they add up to', () => {
  const rows = [];
  for (let n = 0; n < 5; n++) rows.push(
    { ...node(n * 1000, 'Check password', 'false'), payload: { ...node(0, 'Check password', 'false').payload, _id: `n-${n}`, transactionId: `f-${n}/0` } },
    signIn(n * 1000 + 10, 'FAILED', { transactionId: `f-${n}/0` }));
  const { steps, totals } = buildUserActivity(WHO, rows);

  assert.deepEqual(steps.map((step) => [step.title, step.detail, step.count]), [['Could not sign in', 'Login, stopped at Check password (false)', 5]]);
  assert.ok(steps[0].risks.some((risk) => risk.id === 'brute-force'));
  assert.equal(totals.failedSignIns, 5);
});

test('calls fold by place, and what someone else did elsewhere is left out', () => {
  const call = (ms, id, extra = {}) => entry(ms, 'idm-access', { eventName: 'access', userId: ID, http: { request: { method: 'GET', path: `https://t/openidm/managed/alpha_user/${id}?_fields=x` } }, response: { statusCode: '200' }, ...extra });
  const { steps } = buildUserActivity(WHO, [call(1, ID), call(2, ADMIN), call(3, ADMIN, { userId: ADMIN }), signIn(4, 'SUCCESSFUL', { principal: ['jane.doe2'], userId: 'id=x,ou=user' })]);

  assert.deepEqual(steps.map((step) => [step.title, step.detail, step.count]), [['Made a request', 'GET /openidm/managed/alpha_user/…', 2]]);
});

function tenant(rows) {
  const calls = [];
  return { calls, async query(params) {
    calls.push(params);
    const wanted = [...String(params.queryFilter || '').matchAll(/"([^"]+)"/g)].map((match) => match[1]).filter((value) => value !== 'recon');
    const family = params.source.split('-')[0];
    return { data: { result: rows.filter((row) => row.source.startsWith(family) && wanted.some((value) => JSON.stringify(row.payload).includes(value))) } };
  } };
}

test('a username leads to the ID and the ID to the username', async () => {
  const rows = [signIn(1000, 'SUCCESSFUL'), signIn(500, 'FAILED'), change(2000, 'UPDATE', ['/sn'])];
  for (const user of ['jane.doe', ID]) {
    const activity = await traceUser(tenant(rows), { user });
    assert.deepEqual([activity.usernames, activity.ids], [['jane.doe'], [ID]], user);
    assert.deepEqual(activity.steps.map((step) => step.title), ['Could not sign in', 'Signed in', 'Account changed'], user);
  }
});

test('a record that never became an account is still found by its name', async () => {
  const failed = recon(1000, { situation: 'ABSENT', action: 'CREATE', status: 'FAILURE', message: 'Policy validation failed\n\tat x', sourceObjectId: 'system/hr/account/jane.doe' });
  const { steps } = await traceUser(tenant([failed]), { user: 'jane.doe' });

  assert.deepEqual([steps[0].title, steps[0].note, steps[0].reconId], ['Recon failed', 'Policy validation failed', 'recon-1']);
});

test('nobody found is an empty list, and a name cannot break out of the filter', async () => {
  assert.deepEqual((await traceUser(tenant([]), { user: 'nobody' })).steps, []);
  await assert.rejects(traceUser(tenant([]), { user: 'x" or /payload pr' }), /must not contain quotes/);
});

test('a login that AM logs twice is one sign-in', () => {
  const login = (eventName, second, info) => ({
    timestamp: `2026-12-24T10:00:0${second}Z`, source: 'am-authentication', type: 'application/json',
    payload: { _id: eventName, eventName, principal: ['jane.smith'], result: 'SUCCESSFUL', transactionId: 'login-12345/0', entries: [{ info }] }
  });
  const activity = buildUserActivity({ names: ['jane.smith'], ids: [] }, [
    login('AM-LOGIN-COMPLETED', 1, {}), login('AM-TREE-LOGIN-COMPLETED', 2, { treeName: 'CustomerLogin' })
  ]);
  assert.equal(activity.totals.signIns, 1);
  assert.deepEqual(activity.steps.map((step) => [step.title, step.detail, step.count]), [['Signed in', 'CustomerLogin', 1]]);
});

test('following an ID leaves out the same username in another realm', async () => {
  const OTHER = '11111111-48c8-4862-8a87-225d1bf58527';
  const inBravo = { realm: '/bravo', entries: [{ info: { treeName: 'BravoLogin', ipAddress: '198.51.100.7' } }] };
  const rows = [signIn(1000, 'SUCCESSFUL'), signIn(2000, 'FAILED'),
    signIn(3000, 'SUCCESSFUL', { ...inBravo, userId: `id=${OTHER},ou=user,o=bravo` }), signIn(4000, 'FAILED', inBravo),
    entry(5000, 'idm-activity', { eventName: 'activity', operation: 'UPDATE', objectId: `managed/bravo_user/${OTHER}`, after: { userName: 'jane.doe' }, changedFields: ['/sn'] })];

  const activity = await traceUser(tenant(rows), { user: ID });
  assert.deepEqual(activity.steps.map((step) => step.title), ['Signed in', 'Could not sign in']);
  assert.deepEqual(activity.addresses, ['203.0.113.5']);
  assert.equal((await traceUser(tenant(rows), { user: 'jane.doe' })).ids.length, 2);
});

test("a source ID that happens to be someone's username is not them", () => {
  const row = recon(1000, { situation: 'CONFIRMED', action: 'UPDATE', status: 'SUCCESS', sourceObjectId: 'system/hr/account/1001', targetObjectId: `managed/alpha_user/${ADMIN}` });
  assert.deepEqual(buildUserActivity({ names: ['1001'], ids: [] }, [row]).steps, []);
});

test('a logged name that cannot be searched for does not stop the search by ID', async () => {
  const odd = signIn(1000, 'SUCCESSFUL', { principal: ['jane"doe'] });
  const activity = await traceUser(tenant([odd, change(2000, 'UPDATE', ['/sn'])]), { user: ID });
  assert.deepEqual(activity.steps.map((step) => step.title), ['Signed in', 'Account changed']);
  assert.equal(activity.nameSkipped, true);
  assert.equal((await traceUser(tenant([signIn(1000, 'SUCCESSFUL')]), { user: ID })).nameSkipped, false);
});
