const test = require('node:test');
const assert = require('node:assert/strict');
const { namesInPayload, withNames } = require('../../public/js/utils/names');
const ID = '4925a738-48c8-4862-8a87-225d1bf58527';

test('a successful login gives the name behind an ID; a failed one proves nothing', () => {
  const login = (result) => ({ eventName: 'AM-TREE-LOGIN-COMPLETED', result, principal: ['jane.doe'], userId: `id=${ID},ou=user,ou=am-config` });
  assert.deepEqual(namesInPayload(login('SUCCESSFUL')), { [ID]: 'jane.doe' });
  assert.deepEqual(namesInPayload(login('FAILED')), {});
});

test('recon objects and service accounts are named', () => {
  assert.deepEqual(namesInPayload({ targetObject: { _id: ID, userName: 'jane.doe' } }), { [ID]: 'jane.doe' });
  assert.deepEqual(namesInPayload({ userId: ID, roles: ['internal/role/openidm-svcacct'] }), { [ID]: 'service account 4925a738' });
});

test('known IDs are replaced in text and unknown ones are left', () => {
  const other = ID.replace('4925', '1111');
  assert.equal(withNames(`managed/user/${ID.toUpperCase()} and ${other}`, { [ID]: 'jane.doe' }), `managed/user/jane.doe and ${other}`);
});
