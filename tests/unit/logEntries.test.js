const test = require('node:test');
const assert = require('node:assert/strict');
const { normalizeLogEntry, createNoiseFilter, traceIdOf, principalOf } = require('../../src/logs/logEntries');

const message = (payload) => normalizeLogEntry({ payload }).message;

test('a plaintext entry becomes a row whose message is the text', () => {
  const row = normalizeLogEntry({
    timestamp: '2026-01-01T00:00:00Z',
    source: 'am-core',
    type: 'text/plain',
    payload: 'Server started'
  });

  assert.deepEqual(row, {
    timestamp: '2026-01-01T00:00:00Z',
    source: 'am-core',
    type: 'text/plain',
    level: '',
    logger: 'text/plain',
    transactionId: '',
    traceId: '',
    trackingIds: [],
    message: 'Server started',
    payload: { message: 'Server started' }
  });
});

test('a JSON entry exposes level, logger and transaction ID as columns', () => {
  const row = normalizeLogEntry({
    timestamp: '2026-01-01T00:00:00Z',
    source: 'am-core',
    type: 'application/json',
    payload: { level: 'WARN', logger: 'org.forgerock.Thing', transactionId: 'txn-1', message: 'careful' }
  });

  assert.equal(row.level, 'WARN');
  assert.equal(row.logger, 'org.forgerock.Thing');
  assert.equal(row.transactionId, 'txn-1');
  assert.equal(row.message, 'careful');
});

test('columns fall back to the audit-event fields when the logging fields are absent', () => {
  const row = normalizeLogEntry({
    type: 'application/json',
    payload: { severity: 'ERROR', eventName: 'AM-ACCESS-OUTCOME', trackingIds: ['track-1'], timestamp: '2026-02-02T00:00:00Z' }
  });

  assert.equal(row.level, 'ERROR');
  assert.equal(row.logger, 'AM-ACCESS-OUTCOME');
  assert.equal(row.transactionId, '', 'a tracking ID is a session alias, not a transaction ID');
  assert.deepEqual(row.trackingIds, ['track-1']);
  assert.equal(row.timestamp, '2026-02-02T00:00:00Z');
});

test('an entry without a payload produces no row', () => {
  assert.equal(normalizeLogEntry({ timestamp: '2026-01-01T00:00:00Z' }), null);
  assert.equal(normalizeLogEntry(null), null);
});

test('a journey node event reads as event, user, realm and node outcome', () => {
  assert.equal(message({
    eventName: 'AM-NODE-LOGIN-COMPLETED',
    principal: ['id=jane.doe,ou=user,dc=openam,dc=forgerock,dc=org'],
    realm: '/alpha',
    entries: [{ info: { treeName: 'Login', displayName: 'Data Store Decision', nodeOutcome: 'true', authLevel: '0' } }]
  }), 'AM-NODE-LOGIN-COMPLETED | jane.doe | /alpha | Login > Data Store Decision > -> true');
});

test('a uid-style DN is shortened to the username and a non-zero auth level is shown', () => {
  assert.equal(message({
    eventName: 'AM-TREE-LOGIN-COMPLETED',
    result: 'SUCCESSFUL',
    userId: 'uid=jane.doe,ou=people',
    entries: [{ info: { treeName: 'Login', nodeType: 'ScriptedDecisionNode', authLevel: '2' } }]
  }), 'AM-TREE-LOGIN-COMPLETED | SUCCESSFUL | jane.doe | Login > ScriptedDecisionNode > level=2');
});

test('an HTTP access event reads as method, path and status', () => {
  assert.equal(message({
    http: { request: { method: 'GET', path: '/am/json/authenticate' } },
    response: { statusCode: 200 }
  }), 'GET /am/json/authenticate | -> 200');
});

test('an HTTP access outcome shows how long it took and why it failed', () => {
  assert.equal(message({
    http: { request: { method: 'POST', path: '/am/oauth2/access_token' } },
    response: { status: 'FAILED', statusCode: '401', elapsedTime: 43, elapsedTimeUnits: 'MILLISECONDS', detail: { reason: 'Unauthorized' } }
  }), 'POST /am/oauth2/access_token | -> 401 (43ms) | Unauthorized');
});

// Transaction ID shapes below are the ones shown in the AIC log sources documentation.
test('every event of one request shares a trace ID, whatever its event index', () => {
  const ids = [
    'cf2a721c-9cec-4224-bdd1-3a33e1f8ed56',
    'cf2a721c-9cec-4224-bdd1-3a33e1f8ed56/0',
    'cf2a721c-9cec-4224-bdd1-3a33e1f8ed56/4',
    'cf2a721c-9cec-4224-bdd1-3a33e1f8ed56/0/4'
  ];
  for (const transactionId of ids) {
    const row = normalizeLogEntry({ payload: { transactionId } });
    assert.equal(row.transactionId, transactionId);
    assert.equal(row.traceId, 'cf2a721c-9cec-4224-bdd1-3a33e1f8ed56');
  }
  assert.equal(traceIdOf('1634122041174-2e50ecbf0df5407a6870-229391/0'), '1634122041174-2e50ecbf0df5407a6870-229391');
  assert.equal(traceIdOf(' abc/1 '), 'abc');
  assert.equal(traceIdOf(undefined), '');
});

test('an IDM activity event reads as operation, object and changed fields', () => {
  assert.equal(message({
    operation: 'PATCH',
    objectId: 'managed/alpha_user/123',
    status: 'SUCCESS',
    passwordChanged: true,
    changedFields: ['/a', '/b', '/c', '/d', '/e', '/f']
  }), 'PATCH | managed/alpha_user/123 | SUCCESS | passwordChanged | [/a, /b, /c, /d, /e, ...]');
});

test('a payload with nothing recognisable falls back to a JSON preview, never a blank message', () => {
  assert.equal(message({ level: 'INFO', thread: 'main' }), '{"level":"INFO","thread":"main"}');
});

test('long messages are truncated to 500 characters', () => {
  assert.equal(message('x'.repeat(900)).length, 500);
});

const categories = [
  { id: 'health', loggers: ['org.forgerock.Health'], prefixes: ['org.forgerock.monitoring.'] },
  { id: 'plaintext', loggers: ['text/plain'] }
];

test('an enabled category hides entries by exact logger and by logger prefix', () => {
  const isNoise = createNoiseFilter(['health'], categories);

  assert.equal(isNoise({ payload: { logger: 'org.forgerock.Health' } }), true);
  assert.equal(isNoise({ payload: { logger: 'org.forgerock.monitoring.Probe' } }), true);
  assert.equal(isNoise({ payload: { logger: 'org.forgerock.Auth' } }), false);
  assert.equal(isNoise({ type: 'text/plain', payload: 'hello' }), false);
});

test('the text/plain pseudo-logger hides plaintext entries', () => {
  const isNoise = createNoiseFilter(['plaintext'], categories);

  assert.equal(isNoise({ type: 'text/plain', payload: 'hello' }), true);
  assert.equal(isNoise({ type: 'application/json', payload: { logger: 'org.forgerock.Auth' } }), false);
});

test('no enabled categories, or unknown ones, hide nothing', () => {
  for (const ids of [[], ['nope'], undefined, 'health']) {
    const isNoise = createNoiseFilter(ids, categories);
    assert.equal(isNoise({ payload: { logger: 'org.forgerock.Health' } }), false);
  }
});

test('the shipped categories are used by default', () => {
  const shipped = require('../../src/data/categories.json').noiseCategories;
  const category = shipped.find((cat) => (cat.loggers || []).length > 0);
  const isNoise = createNoiseFilter([category.id]);

  assert.equal(isNoise({ payload: { logger: category.loggers[0] } }), true);
});

test('a lowercase severity is shown as an uppercase level, like every other source', () => {
  const row = normalizeLogEntry({
    timestamp: '2026-12-24T00:00:00Z', source: 'environment-access', type: 'application/json',
    payload: { severity: 'info', eventName: 'ENVIRONMENT-ACCESS-OUTCOME', transactionId: 'env-1/0' }
  });

  assert.equal(row.level, 'INFO');
});

test('the viewer\'s own requests to the log API are noise; anyone else\'s are not', () => {
  const isNoise = createNoiseFilter(['own'], [{ id: 'own', loggers: [], ownLogRequests: true }]);
  const logRequest = (userAgent, timestamp = '2026-12-24T10:00:00Z') => ({
    timestamp,
    type: 'application/json', source: 'log-access',
    payload: { eventName: 'LOG-ACCESS-OUTCOME', http: { request: { headers: userAgent ? { 'user-agent': [userAgent] } : {} } } }
  });

  const own = require('../../src/api/clientIdentity').userAgent(Date.parse('2026-12-24T10:00:00Z'));
  assert.equal(isNoise(logRequest(own)), true);
  assert.equal(isNoise(logRequest(own, '2026-12-24T10:05:00Z')), false, 'a name copied from the log hides nothing later');
  assert.equal(isNoise(logRequest('python-requests/2.32.5')), false);
  assert.equal(isNoise(logRequest('aic-sentinel')), false, 'borrowing the name hides nothing');
  assert.equal(isNoise(logRequest('aic-sentinel/' + '0'.repeat(32))), false);
  assert.equal(isNoise(logRequest(null)), false);
});

// ── IDM reconciliation, as the tenant logs it ───────────────────────────
const recon = (payload) => normalizeLogEntry({
  timestamp: '2026-12-24T04:42:26Z', source: 'idm-recon', type: 'application/json',
  payload: { eventName: 'recon', level: 'INFO', mapping: 'systemCsv_managedUser', userId: 'admin-1', ...payload }
}).message;

test('a recon entry says what was compared, what was found and what was done', () => {
  assert.equal(recon({
    entryType: 'entry', reconciling: 'source', situation: 'CONFIRMED', action: 'IGNORE', status: 'SUCCESS',
    sourceObjectId: 'system/csv/account/100', targetObjectId: 'managed/alpha_user/abc'
  }), 'recon | SUCCESS | CONFIRMED -> IGNORE | system/csv/account/100 => managed/alpha_user/abc | systemCsv_managedUser');
});

test('a recon entry with only one side names that side, and a failure carries its reason', () => {
  assert.equal(recon({ entryType: 'entry', reconciling: 'target', situation: 'UNASSIGNED', action: 'IGNORE', status: 'SUCCESS', targetObjectId: 'managed/alpha_user/abc' }),
    'recon | SUCCESS | UNASSIGNED -> IGNORE | managed/alpha_user/abc | systemCsv_managedUser');
  assert.equal(recon({ entryType: 'entry', situation: 'ABSENT', action: 'CREATE', status: 'FAILURE', sourceObjectId: 'system/csv/account/9', exception: 'Policy validation failed' }),
    'recon | FAILURE | ABSENT -> CREATE | system/csv/account/9 | systemCsv_managedUser | Policy validation failed');
});

test('a recon starts with its mapping and who ran it, and ends with the counts that are not zero', () => {
  assert.equal(recon({ entryType: 'start', message: 'Reconciliation initiated by admin-1' }), 'recon started | systemCsv_managedUser | by admin-1');
  assert.equal(recon({
    entryType: 'summary', status: 'SUCCESS', message: 'ABSENT: 0 UNASSIGNED: 10 CONFIRMED: 4 FOUND: 0 ', messageDetail: { duration: 1038 }
  }), 'recon finished | SUCCESS | UNASSIGNED 10, CONFIRMED 4 | systemCsv_managedUser | 1038ms');
});

test('a plain text line that starts with its level is given that level', () => {
  const level = (payload) => normalizeLogEntry({ timestamp: '', source: 'idm-core', type: 'text/plain', payload }).level;
  assert.equal(level('SEVERE: Connector failed'), 'SEVERE');
  assert.equal(level('WARNING: slow query'), 'WARNING');
  assert.equal(level('Information: nothing'), '');
});

test('a username is shown without the spaces typed around it', () => {
  assert.equal(principalOf({ principal: [' jane.doe '] }), 'jane.doe');
});
