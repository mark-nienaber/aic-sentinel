const test = require('node:test');
const assert = require('node:assert/strict');
const { traceTransaction, buildTrace } = require('../../src/logs/trace');

// A login request as AIC logs it: an access attempt, journey nodes, the journey
// outcome, a session, and the access outcome — all sharing one transaction ID.
const T = 'ad56bedd-7dab-45d1-84d9-505b0b64fd6d';
const at = (ms) => new Date(Date.parse('2026-12-24T10:00:00.000Z') + ms).toISOString();
const entry = (ms, source, payload) => ({ timestamp: at(ms), source, type: 'application/json', payload });

const attempt = entry(0, 'am-access', {
  eventName: 'AM-ACCESS-ATTEMPT', transactionId: `${T}/0`, client: { ip: '203.0.113.9' },
  http: { request: { method: 'POST', path: '/am/json/realms/root/realms/alpha/authenticate', headers: { 'user-agent': ['python-requests/2.32.3'] } } }
});
const node = entry(40, 'am-authentication', {
  eventName: 'AM-NODE-LOGIN-COMPLETED', transactionId: `${T}/1`, principal: ['jane.doe'], realm: '/alpha', trackingIds: ['session-alias-1'],
  entries: [{ info: { treeName: 'Login', displayName: 'Data Store Decision', nodeType: 'DataStoreDecisionNode', nodeOutcome: 'true', authLevel: '0' } }]
});
const journey = entry(55, 'am-authentication', {
  eventName: 'AM-TREE-LOGIN-COMPLETED', transactionId: `${T}/2`, principal: ['jane.doe'], realm: '/alpha', result: 'SUCCESSFUL',
  trackingIds: ['session-alias-1'], entries: [{ info: { treeName: 'Login' } }]
});
const debug = { timestamp: at(60), source: 'am-core', type: 'text/plain', payload: `WARN something odd in ${T}/2` };
const outcome = entry(72, 'am-access', {
  eventName: 'AM-ACCESS-OUTCOME', transactionId: `${T}/0`, client: { ip: '203.0.113.9' }, userId: 'id=jane.doe,ou=user,dc=openam',
  http: { request: { method: 'POST', path: '/am/json/realms/root/realms/alpha/authenticate' } },
  response: { status: 'SUCCESSFUL', statusCode: '200', elapsedTime: 72, elapsedTimeUnits: 'MILLISECONDS' }
});

test('a trace lists the request\'s events oldest first with time since the first one', () => {
  const trace = buildTrace(`${T}/2`, [outcome, journey, attempt, debug, node]);

  assert.equal(trace.traceId, T);
  assert.deepEqual(trace.events.map((event) => event.offsetMs), [0, 40, 55, 60, 72]);
  assert.deepEqual(trace.events.map((event) => event.stepMs), [0, 40, 15, 5, 12]);
  assert.deepEqual(trace.events.map((event) => event.source), ['am-access', 'am-authentication', 'am-authentication', 'am-core', 'am-access']);
  assert.equal(trace.events[1].message, 'AM-NODE-LOGIN-COMPLETED | jane.doe | /alpha | Login > Data Store Decision > -> true');
});

test('the summary says how long it took, who was involved and how it ended', () => {
  const { summary } = buildTrace(T, [attempt, node, journey, debug, outcome]);

  assert.equal(summary.startedAt, at(0));
  assert.equal(summary.endedAt, at(72));
  assert.equal(summary.durationMs, 72);
  assert.equal(summary.eventCount, 5);
  assert.deepEqual(summary.sources, [
    { source: 'am-access', count: 2 }, { source: 'am-authentication', count: 2 }, { source: 'am-core', count: 1 }
  ]);
  assert.deepEqual(summary.principals, ['jane.doe']);
  assert.deepEqual(summary.clientAddresses, ['203.0.113.9']);
  assert.deepEqual(summary.trackingIds, ['session-alias-1']);
  assert.deepEqual(summary.request, {
    method: 'POST', path: '/am/json/realms/root/realms/alpha/authenticate', status: '200', elapsedMs: 72
  });
  assert.deepEqual(summary.journeys, [{ tree: 'Login', outcome: 'SUCCESSFUL', principal: 'jane.doe' }]);
});

test('the summary carries the request\'s actor and its risks, most severe first', () => {
  const failed = entry(55, 'am-authentication', { ...journey.payload, result: 'FAILED' });
  const { summary, events } = buildTrace(T, [attempt, node, failed, outcome]);

  assert.deepEqual([summary.actor.kind, summary.actor.name], ['automation', 'Python requests']);
  assert.equal(summary.actor.inherited, undefined);
  assert.equal(events[2].actor.inherited, true, 'later events inherit the actor');
  assert.deepEqual(summary.risks, [{ id: 'failed-login', severity: 'low', reason: 'Failed login for jane.doe from 203.0.113.9', subject: 'jane.doe' }]);
});

test('the summary reports the outer request, not a call it made along the way', () => {
  const inner = entry(60, 'idm-access', {
    eventName: 'access', transactionId: `${T}/0/1`,
    http: { request: { method: 'GET', path: '/openidm/managed/alpha_user' } }, response: { status: 'FAILED', statusCode: '500', elapsedTime: 7 }
  });
  // The inner call's response is the last one logged.
  const innerLast = { ...inner, timestamp: at(80) };
  const { summary } = buildTrace(T, [attempt, outcome, innerLast]);

  assert.deepEqual(summary.request, {
    method: 'POST', path: '/am/json/realms/root/realms/alpha/authenticate', status: '200', elapsedMs: 72
  });
});

test('entries the tenant returns twice appear once, and entries without a payload are skipped', () => {
  const trace = buildTrace(T, [attempt, attempt, { timestamp: at(5) }, outcome]);
  assert.equal(trace.events.length, 2);
});

test('an empty trace is still a well-formed answer', () => {
  const trace = buildTrace(`${T}/0`, []);

  assert.equal(trace.traceId, T);
  assert.deepEqual(trace.events, []);
  assert.equal(trace.summary.eventCount, 0);
  assert.equal(trace.summary.durationMs, 0);
  assert.equal(trace.summary.startedAt, null);
  assert.equal(trace.summary.request, null);
  assert.equal(trace.summary.actor, null);
});

function pagedClient(pages) {
  const calls = [];
  return {
    calls,
    async query(params) {
      calls.push(params);
      return { data: pages[calls.length - 1] };
    }
  };
}

test('tracing follows the tenant\'s pages across AM and IDM until there are no more', async () => {
  const client = pagedClient([
    { result: [attempt, node], pagedResultsCookie: 'page-2' },
    { result: [journey, outcome], pagedResultsCookie: null }
  ]);

  const trace = await traceTransaction(client, { transactionId: `${T}/1`, beginTime: at(-1000), endTime: at(1000) });

  assert.equal(trace.events.length, 4);
  assert.equal(trace.truncated, false);
  assert.deepEqual(client.calls, [
    { source: 'am-everything,idm-everything,environment-access', transactionId: `${T}/1`, beginTime: at(-1000), endTime: at(1000), cookie: undefined },
    { source: 'am-everything,idm-everything,environment-access', transactionId: `${T}/1`, beginTime: at(-1000), endTime: at(1000), cookie: 'page-2' }
  ]);
});

test('a trace bigger than the page allowance stops and says it is truncated', async () => {
  const client = pagedClient([
    { result: [attempt], pagedResultsCookie: 'page-2' },
    { result: [node], pagedResultsCookie: 'page-3' },
    { result: [journey], pagedResultsCookie: 'page-4' }
  ]);

  const trace = await traceTransaction(client, { transactionId: T, maxPages: 2 });

  assert.equal(client.calls.length, 2);
  assert.equal(trace.events.length, 2);
  assert.equal(trace.truncated, true);
});

test('a tenant failure while tracing is passed on unchanged', async () => {
  const failure = new Error('Access denied (403 Forbidden)');
  await assert.rejects(
    () => traceTransaction({ query: async () => { throw failure; } }, { transactionId: T }),
    (error) => error === failure
  );
});

// ── One request, exactly ────────────────────────────────────────────────
test('a trace keeps to its own request when another request\'s ID starts the same way', () => {
  const mine = entry(0, 'am-access', { eventName: 'AM-ACCESS-ATTEMPT', transactionId: 'abc12345-request-2/0/0' });
  const neighbour = entry(5, 'am-access', { eventName: 'AM-ACCESS-ATTEMPT', transactionId: 'abc12345-request-20/0/0' });
  const splitMine = { timestamp: at(8), source: 'am-core', type: 'text/plain', payload: 'part of abc12345-request-2/0/0 that was split' };
  const splitNeighbour = { timestamp: at(9), source: 'am-core', type: 'text/plain', payload: 'part of abc12345-request-20/0/0 that was split' };

  const trace = buildTrace('abc12345-request-2', [mine, neighbour, splitMine, splitNeighbour]);

  assert.deepEqual(trace.events.map((event) => event.timestamp), [at(0), at(8)]);
});

// ── A journey: several requests, one authentication session ────────────
const { buildJourney, traceJourney } = require('../../src/logs/trace');
const J = 'db31db4b-request-';
const SESSION = '6e937e64-381079';
const nodeEvent = (ms, request, name, outcome) => entry(ms, 'am-authentication', {
  eventName: 'AM-NODE-LOGIN-COMPLETED', transactionId: `${J}${request}/0/0`, realm: '/alpha', trackingIds: [SESSION],
  entries: [{ info: { treeName: 'Login', displayName: name, nodeType: 'SomeNode', nodeOutcome: outcome, authLevel: '0' } }]
});
const accessEvent = (ms, request, eventName, extra = {}) => entry(ms, 'am-access', {
  eventName, transactionId: `${J}${request}/0/0`, client: { ip: '203.0.113.9' },
  http: { request: { method: 'POST', path: '/am/json/realms/root/realms/alpha/authenticate' } }, ...extra
});
const journeyEntries = [
  accessEvent(0, 1, 'AM-ACCESS-ATTEMPT'),
  nodeEvent(20, 1, 'Page Node', 'outcome'),
  accessEvent(50, 1, 'AM-ACCESS-OUTCOME', { response: { statusCode: '200', elapsedTime: 50 } }),
  accessEvent(4050, 2, 'AM-ACCESS-ATTEMPT'),
  nodeEvent(4070, 2, 'Data Store Decision', 'true'),
  entry(4090, 'am-authentication', {
    eventName: 'AM-TREE-LOGIN-COMPLETED', transactionId: `${J}2/0/0`, realm: '/alpha', principal: ['jane.doe'], result: 'SUCCESSFUL',
    trackingIds: [SESSION], entries: [{ info: { treeName: 'Login' } }]
  }),
  accessEvent(4100, 2, 'AM-ACCESS-OUTCOME', { response: { statusCode: '200', elapsedTime: 50 } })
];

test('a journey lists its nodes in order with each outcome, ending with the journey\'s result', () => {
  const journey = buildJourney(SESSION, journeyEntries);

  assert.deepEqual(journey.steps.map((step) => [step.node || step.tree, step.outcome, step.final]), [
    ['Page Node', 'outcome', false],
    ['Data Store Decision', 'true', false],
    ['Login', 'SUCCESSFUL', true]
  ]);
});

test('a journey shows each request it ran in and how long the person took between them', () => {
  const journey = buildJourney(SESSION, journeyEntries);

  assert.deepEqual(journey.requests.map((request) => [request.traceId, request.durationMs, request.waitedMs, request.eventCount]), [
    [`${J}1`, 50, null, 3],
    [`${J}2`, 50, 4000, 4]
  ]);
  assert.deepEqual(journey.events.map((event) => event.requestIndex), [0, 0, 0, 1, 1, 1, 1]);
  assert.equal(journey.summary.durationMs, 4100);
});

test('a single request says which authentication session its journey belongs to', () => {
  assert.equal(buildTrace(`${J}1`, journeyEntries).summary.journeyTrackingId, SESSION);
  assert.equal(buildTrace(T, [attempt, outcome]).summary.journeyTrackingId, null);
});

test('fetching a journey finds its requests by tracking ID, then everything they logged', async () => {
  const calls = [];
  const client = {
    async query(params) {
      calls.push(params);
      if (params.trackingId) return { data: { result: journeyEntries.filter((raw) => raw.source === 'am-authentication') } };
      // The tenant matches "contains", so a neighbouring request comes back too.
      return { data: { result: [...journeyEntries, accessEvent(9000, 20, 'AM-ACCESS-ATTEMPT')] } };
    }
  };

  const journey = await traceJourney(client, { trackingId: SESSION, beginTime: at(-1000), endTime: at(10000) });

  assert.equal(calls[0].trackingId, SESSION);
  assert.deepEqual(calls[1].transactionIds, [`${J}1`, `${J}2`]);
  assert.equal(journey.events.length, 7);
  assert.equal(journey.truncated, false);
});

test('a tracking ID with no journey events gives an empty journey after one call', async () => {
  let calls = 0;
  const journey = await traceJourney({ async query() { calls++; return { data: { result: [] } }; } }, { trackingId: SESSION });

  assert.deepEqual([calls, journey.events.length, journey.steps.length], [1, 0, 0]);
});
