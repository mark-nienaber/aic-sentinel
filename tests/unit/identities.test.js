const test = require('node:test');
const assert = require('node:assert/strict');
const { nameIdentities } = require('../../src/logs/identities');

const SERVICE = '4925a738-48c8-4862-8a87-225d1bf58527';
const PERSON = '11111111-48c8-4862-8a87-225d1bf58527';
const access = { source: 'idm-access', payload: { eventName: 'access', userId: SERVICE, roles: ['internal/role/openidm-svcacct'] } };
const signIn = { source: 'am-authentication', payload: { eventName: 'AM-TREE-LOGIN-COMPLETED', result: 'SUCCESSFUL', principal: ['jane.admin'], userId: `id=${PERSON},ou=user,ou=am-config` } };
const tenant = (calls = []) => ({ calls, async query(params) { calls.push(params); return { data: { result: params.source === 'idm-access' ? [access] : [signIn] } }; } });
const seen = [{ id: SERVICE, transactionId: 'svc-request-1/0' }, { id: PERSON, transactionId: 'person-request/0' }, { id: SERVICE, transactionId: 'svc-request-2/0' }, { id: 'openidm-admin' }];

test('service accounts are named from their request and people from their sign-in, in two calls', async () => {
  const client = tenant();
  const names = await nameIdentities(client, seen);

  assert.deepEqual(names, { [SERVICE]: 'service account 4925a738', [PERSON]: 'jane.admin' });
  assert.equal(client.calls.length, 2);
  assert.equal(client.calls[1].queryFilter.includes(SERVICE), false, 'only who is still unknown is looked for');
});

test('nothing is asked when the names are already known, and a failed lookup is no error', async () => {
  const client = tenant();
  await nameIdentities(client, seen, { known: [access, signIn] });
  assert.equal(client.calls.length, 0);

  assert.deepEqual(await nameIdentities({ async query() { throw new Error('rate limited'); } }, seen), {});
});
