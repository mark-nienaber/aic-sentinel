const test = require('node:test');
const assert = require('node:assert/strict');
const TailManager = require('../../src/ws/tailManager');
const { LogApiError } = require('../../src/api/logClient');

// Everything is driven the way the browser drives it: messages in over the
// socket, messages out over the socket.
function fakeWs() {
  return {
    readyState: 1,
    sent: [],
    handlers: {},
    on(event, handler) { this.handlers[event] = handler; },
    send(value) { this.sent.push(JSON.parse(value)); },
    receive(message) { this.handlers.message(Buffer.from(JSON.stringify(message))); },
    ofType(type) { return this.sent.filter((message) => message.type === type); }
  };
}

// Timers are captured so tests decide when the next poll happens.
function fakeTimers() {
  const pending = [];
  return {
    pending,
    setTimer(fn, delayMs) {
      const timer = { fn, delayMs };
      pending.push(timer);
      return timer;
    },
    clearTimer(timer) {
      const index = pending.indexOf(timer);
      if (index >= 0) pending.splice(index, 1);
    },
    fire() {
      const timer = pending.shift();
      timer.fn();
    }
  };
}

function fakeClient(pages) {
  const client = {
    calls: [],
    destroyed: false,
    async tail(sources, cookie, signal) {
      client.calls.push({ sources, cookie });
      const page = pages.length > 1 ? pages.shift() : pages[0];
      if (typeof page === 'function') return page(signal);
      if (page instanceof Error) throw page;
      return page;
    },
    destroy() { client.destroyed = true; }
  };
  return client;
}

const page = (result, extra = {}) => ({
  data: { result, resultCount: result.length, ...extra },
  rateLimit: { limit: 60, remaining: 50, reset: 0 },
  durationMs: 12
});

const tick = () => new Promise((resolve) => setImmediate(resolve));

async function connected(client, timers = fakeTimers()) {
  const ws = fakeWs();
  const manager = new TailManager(ws, { openClient: async () => client, ...timers });
  ws.receive({ type: 'connect', tenantId: 'tenant-1' });
  await tick();
  return { ws, manager, timers };
}

test('connect opens the saved tenant by ID and confirms it', async () => {
  const ws = fakeWs();
  let opened;
  new TailManager(ws, { openClient: async (tenantId) => { opened = tenantId; return fakeClient([page([])]); } });

  ws.receive({ type: 'connect', tenantId: 'tenant-1' });
  await tick();

  assert.equal(opened, 'tenant-1');
  assert.deepEqual(ws.sent, [{ type: 'connected', tenantId: 'tenant-1' }]);
});

test('connect refuses browser-supplied credentials without opening anything', async () => {
  const ws = fakeWs();
  let opened = false;
  new TailManager(ws, { openClient: async () => { opened = true; } });

  for (const field of ['apiKey', 'apiSecret', 'origin', 'customHeaders']) {
    ws.receive({ type: 'connect', tenantId: 'tenant-1', [field]: 'must-not-pass' });
  }
  await tick();

  assert.equal(opened, false);
  assert.equal(ws.sent.length, 4);
  assert.match(ws.sent[0].error, /credentials are not accepted/);
});

test('a failed connect reports why', async () => {
  const ws = fakeWs();
  new TailManager(ws, { openClient: async () => { throw new Error('No saved credentials for tenant'); } });

  ws.receive({ type: 'connect', tenantId: 'tenant-1' });
  await tick();

  assert.deepEqual(ws.sent, [{ type: 'error', error: 'No saved credentials for tenant' }]);
});

test('the latest connect wins even when an earlier one completes afterwards', async () => {
  const ws = fakeWs();
  const resolvers = {};
  new TailManager(ws, {
    openClient: (tenantId) => new Promise((resolve) => { resolvers[tenantId] = resolve; })
  });
  const clientA = fakeClient([page([])]);
  const clientB = fakeClient([page([])]);

  ws.receive({ type: 'connect', tenantId: 'tenant-a' });
  ws.receive({ type: 'connect', tenantId: 'tenant-b' });
  resolvers['tenant-b'](clientB);
  await tick();
  resolvers['tenant-a'](clientA);
  await tick();

  assert.deepEqual(ws.sent, [{ type: 'connected', tenantId: 'tenant-b' }]);
  assert.equal(clientA.destroyed, true);
  assert.equal(clientB.destroyed, false);
});

test('malformed and unknown messages are answered with an error, never a crash', async () => {
  const ws = fakeWs();
  new TailManager(ws, { openClient: async () => fakeClient([page([])]) });

  ws.handlers.message(Buffer.from('null'));
  ws.handlers.message(Buffer.from('[]'));
  ws.handlers.message(Buffer.from('{not json'));
  ws.receive({ type: 'launch_missiles' });
  await tick();

  assert.deepEqual(ws.sent.map((message) => message.error), [
    'Invalid message format', 'Invalid message format', 'Invalid message format', 'Unknown message type'
  ]);
});

test('a socket that fails while sending does not throw', () => {
  const ws = fakeWs();
  ws.send = () => { throw new Error('closed during send'); };
  new TailManager(ws, { openClient: async () => fakeClient([page([])]) });

  assert.doesNotThrow(() => ws.handlers.message(Buffer.from('null')));
});

test('start_tail before connect is refused', async () => {
  const ws = fakeWs();
  new TailManager(ws, { openClient: async () => fakeClient([page([])]) });

  ws.receive({ type: 'start_tail' });
  await tick();

  assert.deepEqual(ws.sent, [{ type: 'error', error: 'Not connected' }]);
});

test('tailing sends display rows, follows the paging cookie and polls at the requested frequency', async () => {
  const client = fakeClient([
    page([{ timestamp: 't1', source: 'am-core', type: 'text/plain', payload: 'first' }], { pagedResultsCookie: 'cookie-1' }),
    page([])
  ]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail', sources: ['am-core', 'idm-core'], pollFrequency: 5 });
  await tick();

  const [first] = ws.ofType('logs');
  assert.equal(first.logs.length, 1);
  assert.equal(first.logs[0].message, 'first');
  assert.equal(first.logs[0].logger, 'text/plain');
  assert.deepEqual(first.rateLimit, { limit: 60, remaining: 50, resetTime: 0 });
  assert.deepEqual(first.pollStats, { pollCount: 1, durationMs: 12, avgDurationMs: 12, consecutiveEmpties: 0, errors: 0 });
  assert.equal(timers.pending[0].delayMs, 5000);

  timers.fire();
  await tick();

  assert.deepEqual(client.calls, [
    { sources: 'am-core,idm-core', cookie: null },
    { sources: 'am-core,idm-core', cookie: 'cookie-1' }
  ]);
  assert.equal(ws.ofType('logs')[1].pollStats.consecutiveEmpties, 1);
});

test('poll frequency is clamped and sources are defaulted when the browser sends nonsense', async () => {
  const client = fakeClient([page([])]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail', sources: ['am-core&evil=1', 42], pollFrequency: 0.001 });
  await tick();

  assert.equal(client.calls[0].sources, 'am-everything,idm-everything');
  assert.equal(timers.pending[0].delayMs, 2000);
});

test('enabled noise categories hide matching entries, and can be changed mid-tail', async () => {
  const categories = require('../../src/data/categories.json').noiseCategories;
  const category = categories.find((cat) => (cat.loggers || []).some((logger) => logger !== 'text/plain'));
  const noisy = { type: 'application/json', payload: { logger: category.loggers.find((logger) => logger !== 'text/plain'), message: 'noise' } };
  const useful = { type: 'application/json', payload: { logger: 'com.example.Useful', message: 'signal' } };
  const at = (timestamp) => page([noisy, useful].map((entry) => ({ ...entry, timestamp })));
  const client = fakeClient([at('2026-12-24T10:00:00Z'), at('2026-12-24T10:00:10Z')]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail', enabledNoiseCategories: [category.id] });
  await tick();
  assert.deepEqual(ws.ofType('logs')[0].logs.map((row) => row.message), ['signal']);

  ws.receive({ type: 'update_filters', enabledNoiseCategories: [] });
  timers.fire();
  await tick();
  assert.deepEqual(ws.ofType('logs')[1].logs.map((row) => row.message), ['noise', 'signal']);
});

test('a rate limit is reported and the next poll waits for retryAfter', async () => {
  const client = fakeClient([
    new LogApiError({ kind: 'rate_limited', statusCode: 429, retryAfter: 17, message: 'Rate limited by tenant — retry in 17s' }),
    page([])
  ]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail', pollFrequency: 5 });
  await tick();

  assert.deepEqual(ws.ofType('error'), [{ type: 'error', error: 'Rate limited — retrying in 17s' }]);
  assert.equal(timers.pending.length, 1);
  assert.equal(timers.pending[0].delayMs, 17000);

  timers.fire();
  await tick();
  assert.equal(ws.ofType('logs')[0].pollStats.errors, 1);
});

test('a tenant error is reported with its message and polling carries on', async () => {
  const client = fakeClient([
    new LogApiError({ kind: 'unavailable', statusCode: 503, message: 'Tenant returned 503 Service Unavailable — try again in a few seconds' }),
    page([])
  ]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail', pollFrequency: 5 });
  await tick();

  assert.match(ws.ofType('error')[0].error, /503 Service Unavailable/);
  assert.equal(timers.pending[0].delayMs, 5000);
});

test('stop_tail aborts the in-flight request quietly and keeps the tenant client for the next start', async () => {
  let aborted = false;
  const client = fakeClient([
    (signal) => new Promise((_resolve, reject) => {
      signal.addEventListener('abort', () => {
        aborted = true;
        reject(new LogApiError({ kind: 'aborted', message: 'Request aborted' }));
      });
    }),
    page([{ type: 'text/plain', payload: 'after restart' }])
  ]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail' });
  await tick();
  ws.receive({ type: 'stop_tail' });
  await tick();

  assert.equal(aborted, true);
  assert.equal(client.destroyed, false);
  assert.equal(timers.pending.length, 0);
  assert.deepEqual(ws.ofType('error'), []);

  ws.receive({ type: 'start_tail' });
  await tick();
  assert.equal(ws.ofType('logs')[0].logs[0].message, 'after restart');
});

test('restarting while a poll is in flight leaves exactly one polling loop', async () => {
  let release;
  const client = fakeClient([
    () => new Promise((resolve) => { release = () => resolve(page([{ type: 'text/plain', payload: 'stale' }])); }),
    page([{ type: 'text/plain', payload: 'fresh' }])
  ]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail' });
  await tick();
  ws.receive({ type: 'start_tail' });
  await tick();
  release();
  await tick();

  assert.deepEqual(ws.ofType('logs').map((message) => message.logs[0].message), ['fresh']);
  assert.equal(timers.pending.length, 1);
});

test('closing the socket stops polling and releases the tenant client', async () => {
  const client = fakeClient([page([])]);
  const { ws, timers } = await connected(client);
  ws.receive({ type: 'start_tail' });
  await tick();

  ws.readyState = 3;
  ws.handlers.close();

  assert.equal(client.destroyed, true);
  assert.equal(timers.pending.length, 0);
});

test('a client that finishes opening after the socket closed is released', async () => {
  const ws = fakeWs();
  let resolveClient;
  new TailManager(ws, { openClient: () => new Promise((resolve) => { resolveClient = resolve; }) });
  const client = fakeClient([page([])]);

  ws.receive({ type: 'connect', tenantId: 'tenant-1' });
  ws.readyState = 3;
  ws.handlers.close();
  resolveClient(client);
  await tick();

  assert.equal(client.destroyed, true);
});

test('an entry AIC sends again on a later tail page is shown only once', async () => {
  const a = { timestamp: 't1', type: 'text/plain', payload: 'a' };
  const b = { timestamp: 't2', type: 'text/plain', payload: 'b' };
  const c = { timestamp: 't3', type: 'text/plain', payload: 'c' };
  const client = fakeClient([page([a, b]), page([b, c]), page([c]), page([a])]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail' });
  await tick();
  for (let i = 0; i < 3; i++) {
    timers.fire();
    await tick();
  }

  const pages = ws.ofType('logs');
  assert.deepEqual(pages.map((message) => message.logs.map((row) => row.message)), [['a', 'b'], ['c'], [], []]);
  assert.equal(pages[2].pollStats.consecutiveEmpties, 1, 'a page holding only a repeat counts as empty');
});

test('an empty page is counted even though AIC reports resultCount as a string', async () => {
  const client = fakeClient([{ data: { result: [], resultCount: '0' }, rateLimit: {}, durationMs: 1 }]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail' });
  await tick();
  timers.fire();
  await tick();

  assert.deepEqual(ws.ofType('logs').map((message) => message.pollStats.consecutiveEmpties), [1, 2]);
});

test('tailed rows carry risks and the actor, tracked across polls', async () => {
  const failed = (n) => ({
    timestamp: new Date(Date.parse('2026-12-24T10:00:00Z') + n * 1000).toISOString(),
    source: 'am-authentication', type: 'application/json',
    payload: { eventName: 'AM-TREE-LOGIN-COMPLETED', principal: ['jane.doe'], realm: '/alpha', result: 'FAILED', transactionId: `t-${n}/0` }
  });
  const client = fakeClient([page([failed(1), failed(2), failed(3)]), page([failed(4), failed(5)])]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail' });
  await tick();
  timers.fire();
  await tick();

  const rows = ws.ofType('logs').flatMap((message) => message.logs);
  assert.deepEqual(rows.map((row) => row.risks[0].id), ['failed-login', 'failed-login', 'failed-login', 'failed-login', 'brute-force']);
  assert.equal(rows[0].actor, null);
});

test('a risky entry is shown even when its logger is filtered as noise', async () => {
  const categories = require('../../src/data/categories.json').noiseCategories;
  const category = categories.find((cat) => (cat.loggers || []).some((logger) => logger !== 'text/plain'));
  const logger = category.loggers.find((name) => name !== 'text/plain');
  const noisy = (payload) => ({ timestamp: '2026-12-24T10:00:00Z', type: 'application/json', payload: { logger, ...payload } });
  const client = fakeClient([page([
    noisy({ message: 'routine' }),
    noisy({ eventName: 'AM-CONFIG-CHANGE', operation: 'MODIFY', objectId: 'ou=journeys' })
  ])]);
  const { ws } = await connected(client);

  ws.receive({ type: 'start_tail', enabledNoiseCategories: [category.id] });
  await tick();

  const rows = ws.ofType('logs')[0].logs;
  assert.equal(rows.length, 1);
  assert.equal(rows[0].risks[0].id, 'config-change');
});

test('several entries sent again after an empty page are shown and counted only once', async () => {
  const entry = (n) => ({
    timestamp: new Date(Date.parse('2026-12-24T10:00:00Z') + n * 1000).toISOString(),
    source: 'am-authentication', type: 'application/json',
    payload: { eventName: 'AM-TREE-LOGIN-COMPLETED', principal: ['jane.doe'], realm: '/alpha', result: 'FAILED' }
  });
  const client = fakeClient([page([entry(1), entry(2), entry(3)]), page([]), page([entry(2), entry(3), entry(4)])]);
  const { ws, timers } = await connected(client);

  ws.receive({ type: 'start_tail' });
  await tick();
  timers.fire();
  await tick();
  timers.fire();
  await tick();

  const rows = ws.ofType('logs').flatMap((message) => message.logs);
  assert.deepEqual(rows.map((row) => row.timestamp), [1, 2, 3, 4].map((n) => entry(n).timestamp));
  assert.equal(rows.some((row) => row.risks.some((risk) => risk.id === 'brute-force')), false, 'four failures, not six');
});

test('identical lines inside one page are separate events', async () => {
  const line = { timestamp: '2026-12-24T10:00:00Z', source: 'am-core', type: 'text/plain', payload: 'retrying' };
  const { ws } = await connected(fakeClient([page([line, line])]));

  ws.receive({ type: 'start_tail' });
  await tick();

  assert.equal(ws.ofType('logs')[0].logs.length, 2);
});
