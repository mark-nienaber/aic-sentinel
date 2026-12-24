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
  assert.deepEqual(summary.risks, [{ id: 'failed-login', severity: 'low', reason: 'Failed login for jane.doe from 203.0.113.9' }]);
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
