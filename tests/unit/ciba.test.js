const test = require('node:test');
const assert = require('node:assert/strict');
const { buildCiba, traceCiba } = require('../../src/logs/ciba');

const S = 'session-0001';
const at = (ms) => new Date(Date.parse('2026-12-24T10:00:00.000Z') + ms).toISOString();
const entry = (ms, source, payload) => ({ timestamp: at(ms), source, type: 'application/json', payload });
const access = (ms, txn, path, statusCode) => entry(ms, 'am-access', {
  eventName: statusCode ? 'AM-ACCESS-OUTCOME' : 'AM-ACCESS-ATTEMPT', transactionId: `${txn}/0`,
  http: { request: { method: 'POST', path: `https://t/am/oauth2/realms/root/realms/alpha/${path}` } },
  ...(statusCode ? { response: { statusCode: String(statusCode) }, userId: 'id=agent-console,ou=agent,ou=am-config' } : {})
});
const node = (ms, txn, name, outcome, { tree = 'Ciba', type = 'ScriptedDecisionNode', session = S } = {}) => entry(ms, 'am-authentication', {
  eventName: 'AM-NODE-LOGIN-COMPLETED', transactionId: `${txn}/0`, principal: ['jane'], trackingIds: [session],
  entries: [{ info: { treeName: tree, displayName: name, nodeType: type, nodeOutcome: outcome } }]
});
const end = (ms, txn, result, tree = 'Ciba', session = S) => entry(ms, 'am-authentication', {
  eventName: 'AM-TREE-LOGIN-COMPLETED', transactionId: `${txn}/0`, principal: ['jane'], trackingIds: [session], result, entries: [{ info: { treeName: tree } }]
});
const request = [access(0, 'ask-00001', 'bc-authorize'), node(20, 'ask-00001', 'Find customer', 'found'), access(50, 'ask-00001', 'bc-authorize', 200)];
const poll = (ms, n, outcome) => [access(ms, `poll-000${n}`, 'access_token'), node(ms + 10, `poll-000${n}`, 'Check decision', outcome)];
const approved = [...request, ...poll(2000, 1, 'pending'), ...poll(4000, 2, 'pending'), ...poll(6000, 3, 'approved'),
  end(6020, 'poll-0003', 'SUCCESSFUL'), access(6050, 'poll-0003', 'access_token', 200)];
const customer = [node(5000, 'cust-00001', 'Approve or reject', 'approved', { tree: 'Approval', session: 'session-0002' })];

test('an approved request runs from the agent asking to the token, with the waiting folded together', () => {
  const ciba = buildCiba(S, approved, { customerEntries: customer });

  assert.deepEqual([ciba.outcome, ciba.customer, ciba.client, ciba.journey, ciba.polls], ['issued', 'jane', 'agent-console', 'Ciba', 3]);
  assert.deepEqual(ciba.steps.map((step) => [step.lane, step.title]), [
    ['agent', 'Asked for the customer to be authenticated'],
    ['tenant', 'Find customer'],
    ['agent', 'Asked for the token 2 times, customer still deciding'],
    ['customer', 'Approve or reject'],
    ['agent', 'Asked for the token'],
    ['tenant', 'Check decision'],
    ['tenant', 'Journey Ciba finished'],
    ['tenant', 'Token issued to the agent']
  ]);
  assert.equal(ciba.steps[3].likely, true, 'the customer journey is matched, not proven');
});

test('a request refused at once, a rejection, and one still waiting each say so', () => {
  const refused = buildCiba(S, [access(0, 'ask-00001', 'bc-authorize'), end(20, 'ask-00001', 'FAILED'), access(30, 'ask-00001', 'bc-authorize', 400)]);
  const rejected = buildCiba(S, [...request, ...poll(2000, 1, 'rejected'), end(2020, 'poll-0001', 'FAILED'), access(2030, 'poll-0001', 'access_token', 400)]);
  const waiting = buildCiba(S, [...request, ...poll(2000, 1, 'pending')]);

  assert.deepEqual([refused.outcome, rejected.outcome, waiting.outcome], ['refused', 'refused', 'waiting']);
});

test('fetching finds the session, then its requests, then the customer nearby', async () => {
  const calls = [];
  const client = {
    async query(params) {
      calls.push(params);
      if (params.trackingId) return { data: { result: approved.filter((raw) => raw.source === 'am-authentication') } };
      return { data: { result: params.transactionIds ? approved : customer } };
    }
  };

  const ciba = await traceCiba(client, { trackingId: S });

  assert.equal(calls[2].queryFilter, '/payload/principal eq "jane"');
  assert.equal(ciba.outcome, 'issued');
  assert.equal(ciba.steps.filter((step) => step.lane === 'customer').length, 1);
});

test('the customer\'s earlier approval of another request is left out', () => {
  const earlier = [
    node(-3000, 'cust-00000', 'Sign in', 'outcome', { tree: 'Approval', session: 'session-0000' }),
    node(1000, 'cust-00000', 'Approve or reject', 'approved', { tree: 'Approval', session: 'session-0000' }),
    node(1500, 'other-poll', 'Check decision', 'pending', { session: 'session-0009' })
  ];

  assert.deepEqual(buildCiba(S, approved, { customerEntries: earlier }).steps.filter((step) => step.lane === 'customer'), []);
});
