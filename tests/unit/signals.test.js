const test = require('node:test');
const assert = require('node:assert/strict');
const { createSignalDetector } = require('../../src/logs/signals');
const { normalizeLogEntry } = require('../../src/logs/logEntries');

// Payload shapes follow the examples in the AIC "Log sources" documentation.
let clock = Date.parse('2026-12-24T10:00:00Z');
function row(payload, { source = 'am-authentication', at } = {}) {
  clock += 1000;
  return normalizeLogEntry({
    timestamp: new Date(at ?? clock).toISOString(),
    source,
    type: 'application/json',
    payload
  });
}

const login = (principal, result, extra = {}) => ({
  eventName: 'AM-TREE-LOGIN-COMPLETED', topic: 'authentication', component: 'Authentication',
  principal: [principal], realm: '/alpha', result, transactionId: `${principal}-${clock}/0`, ...extra
});
const access = (ip, transactionId, extra = {}) => ({
  eventName: 'AM-ACCESS-ATTEMPT', topic: 'access', client: { ip }, transactionId,
  http: { request: { method: 'POST', path: '/am/json/realms/root/realms/alpha/authenticate', headers: {} } }, ...extra
});
const ids = (annotated) => annotated.risks.map((risk) => risk.id);

test('an ordinary event carries no risks and no actor', () => {
  const annotated = createSignalDetector().annotate(row(login('jane.doe', 'SUCCESSFUL')));

  assert.deepEqual(annotated.risks, []);
  assert.equal(annotated.actor, null);
  assert.equal(annotated.message.includes('jane.doe'), true, 'the row itself is preserved');
});

test('a failed login is a low risk that names the user and, when known, the address', () => {
  const detector = createSignalDetector();
  detector.annotate(row(access('203.0.113.9', 'txn-1/0'), { source: 'am-access' }));

  const annotated = detector.annotate(row(login('jane.doe', 'FAILED', { transactionId: 'txn-1/1' })));

  assert.deepEqual(annotated.risks, [{ id: 'failed-login', severity: 'low', reason: 'Failed login for jane.doe from 203.0.113.9', subject: 'jane.doe' }]);
});

test('repeated failed logins for one user become a high brute-force risk', () => {
  const detector = createSignalDetector();
  const results = Array.from({ length: 5 }, () => detector.annotate(row(login('jane.doe', 'FAILED'))));

  assert.deepEqual(ids(results[3]), ['failed-login']);
  assert.deepEqual(ids(results[4]), ['brute-force', 'failed-login']);
  assert.equal(results[4].risks[0].severity, 'high');
  assert.match(results[4].risks[0].reason, /5 failed logins for jane\.doe within 5 min/);
});

test('failures spread over a long time are not a brute-force attempt', () => {
  const detector = createSignalDetector();
  const start = Date.parse('2026-12-24T12:00:00Z');
  const results = Array.from({ length: 6 }, (_unused, index) =>
    detector.annotate(row(login('jane.doe', 'FAILED'), { at: start + index * 4 * 60 * 1000 })));

  assert.equal(results.some((result) => ids(result).includes('brute-force')), false);
});

test('a successful login straight after a run of failures is a high risk', () => {
  const detector = createSignalDetector();
  for (let i = 0; i < 5; i++) detector.annotate(row(login('jane.doe', 'FAILED')));

  const annotated = detector.annotate(row(login('jane.doe', 'SUCCESSFUL')));

  assert.deepEqual(ids(annotated), ['login-after-failures']);
  assert.match(annotated.risks[0].reason, /Successful login for jane\.doe after 5 failed attempts/);

  const nextLogin = detector.annotate(row(login('jane.doe', 'SUCCESSFUL')));
  assert.deepEqual(ids(nextLogin), [], 'a run of failures is flagged once, not on every later login');
});

test('one address failing logins for many users is a high password-spray risk', () => {
  const detector = createSignalDetector();
  let last;
  for (let i = 1; i <= 5; i++) {
    detector.annotate(row(access('198.51.100.7', `spray-${i}/0`), { source: 'am-access' }));
    last = detector.annotate(row(login(`user${i}`, 'FAILED', { transactionId: `spray-${i}/1` })));
  }

  assert.deepEqual(ids(last), ['password-spray', 'failed-login']);
  assert.match(last.risks[0].reason, /5 different users from 198\.51\.100\.7/);
});

test('a tenant administrator login in the root realm is a medium risk', () => {
  const annotated = createSignalDetector().annotate(row(login('amadmin', 'SUCCESSFUL', { realm: '/' })));

  assert.deepEqual(annotated.risks, [{ id: 'admin-login', severity: 'medium', reason: 'Login in the root realm, where tenant administrators sign in: amadmin', subject: 'amadmin' }]);
});

test('one login attempt logged as two outcome events counts as one failure', () => {
  const detector = createSignalDetector();
  let last;
  for (let i = 1; i <= 4; i++) {
    detector.annotate(row({ ...login('jane.doe', 'FAILED', { transactionId: `dup-${i}/1` }), eventName: 'AM-LOGIN-COMPLETED' }));
    last = detector.annotate(row(login('jane.doe', 'FAILED', { transactionId: `dup-${i}/2` })));
  }

  assert.deepEqual(ids(last), ['failed-login'], 'four attempts, eight events: still below the threshold of five');
});

test('many failed logins from one address are brute force even when no user is named', () => {
  const detector = createSignalDetector();
  let last;
  for (let i = 1; i <= 10; i++) {
    detector.annotate(row(access('198.51.100.20', `anon-${i}/0`), { source: 'am-access' }));
    const payload = login('ignored', 'FAILED', { transactionId: `anon-${i}/1` });
    delete payload.principal;
    last = detector.annotate(row(payload));
  }

  assert.deepEqual(ids(last), ['brute-force', 'failed-login']);
  assert.match(last.risks[0].reason, /10 failed logins from 198\.51\.100\.20 within 5 min/);
});

test('an IDM configuration change is flagged, and reading configuration is not', () => {
  const detector = createSignalDetector();
  const changed = detector.annotate(row({ eventName: 'CONFIG', operation: 'UPDATE', objectId: 'managed', userId: 'admin.user' }, { source: 'idm-config' }));
  const read = detector.annotate(row({ eventName: 'CONFIG', topic: 'config', operation: 'READ', objectId: 'managed' }, { source: 'idm-config' }));

  assert.deepEqual(ids(changed), ['config-change']);
  assert.deepEqual(ids(read), []);
});

test('a configuration change is a medium risk that says what changed and who did it', () => {
  const annotated = createSignalDetector().annotate(row({
    eventName: 'AM-CONFIG-CHANGE', topic: 'config', operation: 'CREATE',
    objectId: 'ou=OAuth2Client,ou=services', runAs: 'id=admin.user,ou=user,dc=openam', transactionId: 'cfg-1/0'
  }, { source: 'am-config' }));

  assert.deepEqual(annotated.risks, [{
    id: 'config-change', severity: 'medium', reason: 'Configuration create: ou=OAuth2Client,ou=services by admin.user', subject: 'admin.user'
  }]);
});

test('changing a secret or promoting is a high risk; reading them is not', () => {
  const detector = createSignalDetector();
  const esv = (method) => ({
    eventName: 'ESV-ACCESS-OUTCOME', topic: 'access', userId: 'admin.user', transactionId: `esv-${method}/0`,
    http: { request: { method, path: '/environment/secrets/esv-db-password' } }, response: { status: 'SUCCESS', statusCode: 200 }
  });

  const changed = detector.annotate(row(esv('PUT'), { source: 'environment-access' }));
  const read = detector.annotate(row(esv('GET'), { source: 'environment-access' }));
  const logRead = detector.annotate(row({ ...esv('POST'), eventName: 'LOG-ACCESS-OUTCOME' }, { source: 'environment-access' }));

  assert.deepEqual(changed.risks, [{
    id: 'environment-change', severity: 'high',
    reason: 'Secret or variable changed: PUT /environment/secrets/esv-db-password by admin.user', subject: 'admin.user'
  }]);
  assert.deepEqual(read.risks, []);
  assert.deepEqual(logRead.risks, [], 'Sentinel reading logs is not a risk');
});

test('a password change is a medium risk', () => {
  const detector = createSignalDetector();
  const selfService = detector.annotate(row({ eventName: 'AM-SELFSERVICE-PASSWORDCHANGE-COMPLETED', userId: 'jane.doe' }, { source: 'am-activity' }));
  const idm = detector.annotate(row({ eventName: 'activity', operation: 'PATCH', objectId: 'managed/alpha_user/123', passwordChanged: true }, { source: 'idm-activity' }));

  assert.deepEqual(ids(selfService), ['credential-change']);
  assert.equal(idm.risks[0].reason, 'Password changed for managed/alpha_user/123');
});

test('a burst of denied requests from one address is a medium risk', () => {
  const detector = createSignalDetector({ thresholds: { deniedRequestsPerAddress: 3 } });
  const denied = () => detector.annotate(row({
    eventName: 'AM-ACCESS-OUTCOME', client: { ip: '192.0.2.44' },
    http: { request: { method: 'GET', path: '/am/json/users' } }, response: { status: 'FAILED', statusCode: '403' }
  }, { source: 'am-access' }));

  assert.deepEqual(ids(denied()), []);
  assert.deepEqual(ids(denied()), []);
  assert.deepEqual(ids(denied()), ['access-denied-burst']);
});

const withUserAgent = (userAgent, extra = {}) => ({
  eventName: 'AM-ACCESS-ATTEMPT', topic: 'access', client: { ip: '203.0.113.9' }, transactionId: 'ua-1/0',
  http: { request: { method: 'GET', path: '/am/oauth2/userinfo', headers: { 'User-Agent': [userAgent] } } }, ...extra
});

test('a known AI agent user agent identifies the actor', () => {
  const annotated = createSignalDetector().annotate(row(
    withUserAgent('Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)'),
    { source: 'am-access' }
  ));

  assert.equal(annotated.actor.kind, 'ai-agent');
  assert.equal(annotated.actor.name, 'Anthropic ClaudeBot');
  assert.equal(annotated.actor.confidence, 'identified');
  assert.match(annotated.actor.evidence, /^User-Agent: Mozilla/);
});

test('a scripting tool is automation, and an ordinary browser is nobody special', () => {
  const detector = createSignalDetector();
  const script = detector.annotate(row(withUserAgent('python-requests/2.32.3', { transactionId: 'ua-2/0' }), { source: 'am-access' }));
  const browser = detector.annotate(row(
    withUserAgent('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15', { transactionId: 'ua-3/0' }),
    { source: 'am-access' }
  ));

  assert.deepEqual([script.actor.kind, script.actor.name], ['automation', 'Python requests']);
  assert.equal(browser.actor, null);

  const phone = detector.annotate(row(
    withUserAgent('Mozilla/5.0 (Linux; Android 14; Node 1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36', { transactionId: 'ua-5/0' }),
    { source: 'am-access' }
  ));
  assert.equal(phone.actor, null, 'a phone whose model name looks like a tool is still a person');
});

test('user agent headers are read whatever their case and whether or not they are arrays', () => {
  const annotated = createSignalDetector().annotate(row({
    eventName: 'access', transactionId: 'ua-4/0',
    http: { request: { method: 'GET', path: '/openidm/managed/alpha_user', headers: { 'user-agent': 'curl/8.7.1' } } }
  }, { source: 'idm-access' }));

  assert.equal(annotated.actor.name, 'curl');
});

const tokenRequest = (clientId, grantType = 'authorization_code') => ({
  eventName: 'AM-ACCESS-ATTEMPT', component: 'OAuth', transactionId: `tok-${clientId}/0`,
  http: { request: { method: 'POST', path: '/am/oauth2/alpha/access_token', headers: {} } },
  request: { detail: { client_id: clientId, grant_type: grantType, scope: 'openid' } }
});

test('an OAuth client declared as an agent is an AI agent with the highest confidence', () => {
  const detector = createSignalDetector({ agentClientIds: ['Support-Assistant'] });
  const annotated = detector.annotate(row(tokenRequest('support-assistant'), { source: 'am-access' }));

  assert.deepEqual(
    [annotated.actor.kind, annotated.actor.name, annotated.actor.confidence],
    ['ai-agent', 'support-assistant', 'declared']
  );
});

test('an OAuth client whose name suggests an agent is only suspected', () => {
  const detector = createSignalDetector();
  const suspected = detector.annotate(row(tokenRequest('hr-mcp-server'), { source: 'am-access' }));
  const plain = detector.annotate(row(tokenRequest('retail-web-app'), { source: 'am-access' }));

  assert.deepEqual([suspected.actor.kind, suspected.actor.confidence], ['ai-agent', 'suspected']);
  assert.equal(plain.actor, null, 'a name merely containing those letters is not enough');
  for (const policyAgent of ['web-agent', 'java-agent', 'ig-agent']) {
    assert.equal(detector.annotate(row(tokenRequest(policyAgent), { source: 'am-access' })).actor, null, `${policyAgent} is an ordinary policy agent`);
  }
});

test('a client credentials grant is automation acting as itself', () => {
  const annotated = createSignalDetector().annotate(row(tokenRequest('nightly-sync', 'client_credentials'), { source: 'am-access' }));

  assert.deepEqual([annotated.actor.kind, annotated.actor.name], ['automation', 'nightly-sync']);
});

test('every later event of a request inherits the actor identified on its access event', () => {
  const detector = createSignalDetector();
  detector.annotate(row(withUserAgent('ChatGPT-User/1.0', { transactionId: 'req-9/0' }), { source: 'am-access' }));

  const sameRequest = detector.annotate(row(login('jane.doe', 'SUCCESSFUL', { transactionId: 'req-9/3' })));
  const otherRequest = detector.annotate(row(login('jane.doe', 'SUCCESSFUL', { transactionId: 'req-10/0' })));

  assert.equal(sameRequest.actor.name, 'ChatGPT (user-initiated)');
  assert.equal(sameRequest.actor.inherited, true);
  assert.equal(otherRequest.actor, null);
});

test('a privileged action by an AI agent is escalated to a high risk', () => {
  const detector = createSignalDetector({ agentClientIds: ['ops-agent'] });
  detector.annotate(row({ ...tokenRequest('ops-agent'), transactionId: 'priv-1/0' }, { source: 'am-access' }));

  const annotated = detector.annotate(row({
    eventName: 'AM-CONFIG-CHANGE', topic: 'config', operation: 'MODIFY', objectId: 'ou=journeys', transactionId: 'priv-1/2'
  }, { source: 'am-config' }));

  assert.deepEqual(ids(annotated), ['agent-privileged-action', 'config-change']);
  assert.match(annotated.risks[0].reason, /AI agent \(ops-agent\)/);
});

test('plaintext rows and rows without timestamps are annotated without error', () => {
  const detector = createSignalDetector();
  const annotated = detector.annotate(normalizeLogEntry({ type: 'text/plain', payload: 'ERROR something broke' }));

  assert.deepEqual(annotated.risks, []);
  assert.equal(annotated.actor, null);
});

// ── Shapes below were observed on a live tenant ─────────────────────────
const UA = (value) => ({ 'user-agent': [value] });
const clientLogin = (clientId, transactionId) => ({
  eventName: 'AM-LOGIN-COMPLETED', topic: 'authentication', component: 'Authentication', realm: '/', result: 'SUCCESSFUL',
  principal: [clientId], userId: `id=${clientId},ou=agent,ou=am-config`, transactionId,
  entries: [{ moduleId: 'Application', info: { authIndex: 'module_instance', authIndexValue: 'Application', authLevel: '0', ipAddress: '136.67.54.88' } }]
});
const call = (transactionId, userAgent, extra = {}) => ({
  eventName: 'AM-ACCESS-ATTEMPT', topic: 'access', component: 'OAuth', client: { ip: '136.67.54.88' }, transactionId,
  http: { request: { method: 'POST', path: 'https://tenant.forgeblocks.com/am/oauth2/introspect', headers: UA(userAgent) } }, ...extra
});

test('an OAuth client authenticating in the root realm is not an administrator login', () => {
  const annotated = createSignalDetector().annotate(row(clientLogin('openidm-resource-server', 'svc-1/0/0')));

  assert.deepEqual(annotated.risks, []);
});

test('a journey login in the root realm is still an administrator login', () => {
  const annotated = createSignalDetector().annotate(row(login('admin@example.com', 'SUCCESSFUL', {
    realm: '/', entries: [{ info: { authLevel: '0', ipAddress: '203.0.113.9', treeName: 'FRLogin' } }]
  })));

  assert.deepEqual(ids(annotated), ['admin-login']);
});

test('calls made by the platform\'s own services are not labelled as automation', () => {
  const detector = createSignalDetector();
  const rows = [
    row(call('svc-2/0/0', 'Java/21.0.13.1'), { source: 'am-access' }),
    row(clientLogin('auto-analytics-resource-server', 'svc-2/0/0')),
    row(call('svc-2/0/0', 'Java/21.0.13.1', { eventName: 'AM-ACCESS-OUTCOME', userId: 'id=auto-analytics-resource-server,ou=agent,ou=am-config' }), { source: 'am-access' })
  ];
  detector.observe(rows);

  assert.deepEqual(rows.map((entry) => detector.annotate(entry).actor), [null, null, null]);
});

test('a call to the platform\'s internal address is not labelled as automation', () => {
  const annotated = createSignalDetector().annotate(row(call('svc-3/0', 'Go-http-client/1.1', {
    http: { request: { method: 'GET', path: 'https://am.fr-platform/am/oauth2/realms/root/.well-known/openid-configuration', headers: UA('Go-http-client/1.1') } }
  }), { source: 'am-access' }));

  assert.equal(annotated.actor, null);
});

test('a script calling the tenant is still labelled when the platform makes calls on its behalf', () => {
  const detector = createSignalDetector();
  const rows = [
    row(call('req-20/0/0', 'python-requests/2.32.3'), { source: 'am-access' }),
    row(call('req-20/0/0/4/0', 'Go-http-client/1.1'), { source: 'am-access' }),
    row(clientLogin('org-environment-resource-server', 'req-20/0/0/4/0'))
  ];
  detector.observe(rows);
  const [script, platformCall, platformLogin] = rows.map((entry) => detector.annotate(entry));

  assert.equal(script.actor.name, 'Python requests');
  assert.deepEqual([platformCall.actor.name, platformCall.actor.inherited], ['Python requests', true]);
  assert.equal(platformLogin.actor.name, 'Python requests');
});

test('a person\'s request does not inherit the actor of a call made further down the chain', () => {
  const detector = createSignalDetector();
  detector.annotate(row(call('req-21/0/0/7/0', 'curl/8.4.0'), { source: 'am-access' }));

  const outer = detector.annotate(row(call('req-21/0/0', 'Mozilla/5.0 (Macintosh) Firefox/163.0'), { source: 'am-access' }));

  assert.equal(outer.actor, null);
});

test('a login event names the address it came from, so failures are counted per address', () => {
  const detector = createSignalDetector();
  let last;
  for (let attempt = 0; attempt < 10; attempt++) {
    last = detector.annotate(row(login(`user-${attempt % 4}`, 'FAILED', {
      transactionId: `addr-${attempt}/0/0`, entries: [{ info: { ipAddress: '198.51.100.20', treeName: 'Login' } }]
    })));
  }

  assert.match(last.risks.find((risk) => risk.id === 'brute-force').reason, /10 failed logins from 198\.51\.100\.20/);
});

// ── A shared address ────────────────────────────────────────────────────
const failedFrom = (detector, user, n) => detector.annotate(row(login(user, 'FAILED', {
  transactionId: `shared-${n}/0/0`, entries: [{ info: { ipAddress: '198.51.100.30', treeName: 'Login' } }]
})));
const severityOf = (annotated, id) => annotated.risks.find((risk) => risk.id === id)?.severity;

test('a password spray is raised once; failures that follow belong to it without each being high', () => {
  const detector = createSignalDetector();
  const results = Array.from({ length: 7 }, (_unused, n) => failedFrom(detector, `person-${n}`, n));

  assert.deepEqual(results.map((result) => severityOf(result, 'password-spray')),
    [undefined, undefined, undefined, undefined, 'high', 'low', 'low']);
  assert.equal(ids(results[6])[0], 'failed-login', 'the row itself reads as a failed login');
});

test('a password spray that doubles in size is raised again', () => {
  const detector = createSignalDetector();
  const results = Array.from({ length: 10 }, (_unused, n) => failedFrom(detector, `grow-${n}`, `g${n}`));

  assert.equal(severityOf(results[8], 'password-spray'), 'low');
  assert.equal(severityOf(results[9], 'password-spray'), 'high');
});

// ── Journeys that check nothing ─────────────────────────────────────────
const journeyRun = (nodes, { session = 'sess-1', txn = 'jrn-1', tree = 'Probe' } = {}) => {
  const detector = createSignalDetector();
  for (const [nodeType, nodeOutcome] of nodes) {
    detector.annotate(row({ eventName: 'AM-NODE-LOGIN-COMPLETED', transactionId: `${txn}/0`, trackingIds: [session], entries: [{ info: { treeName: tree, nodeType, nodeOutcome } }] }));
  }
  return detector.annotate(row(login('jane.doe', 'SUCCESSFUL', { transactionId: `${txn}/0`, trackingIds: [session], entries: [{ info: { treeName: tree } }] })));
};

test('a journey that succeeds without checking any credential is a medium risk about that journey', () => {
  const [risk] = journeyRun([['UsernameCollectorNode', 'outcome'], ['ScriptedDecisionNode', 'created']]).risks;

  assert.deepEqual([risk.id, risk.severity, risk.subject], ['no-authentication', 'medium', 'Probe']);
});

test('a checked credential, a new account or a half-seen journey is not flagged; a failed check does not count', () => {
  assert.deepEqual(ids(journeyRun([['UsernameCollectorNode', 'outcome'], ['DataStoreDecisionNode', 'true']])), []);
  assert.deepEqual(ids(journeyRun([['ValidatedPasswordNode', 'outcome'], ['CreateObjectNode', 'CREATED']])), []);
  assert.deepEqual(ids(journeyRun([['ScriptedDecisionNode', 'true']], { txn: 'jrn-request-3' })), []);
  assert.deepEqual(ids(journeyRun([['WebAuthnAuthenticationNode', 'noDevice']])), ['no-authentication']);
});

test('an administrator login is flagged whatever the account is called', () => {
  assert.deepEqual(ids(createSignalDetector().annotate(row(login('org-evil-client', 'SUCCESSFUL', { realm: '/' })))), ['admin-login']);
});

test('an entry holding a secret is flagged without repeating it', () => {
  const [risk] = createSignalDetector().annotate(row({ eventName: 'recon', targetObject: { password: `{SSHA512}${'q7'.repeat(20)}` } }, { source: 'idm-recon' })).risks;

  assert.deepEqual([risk.id, risk.severity], ['secret-in-log', 'medium']);
  assert.match(risk.reason, /a password hash \(targetObject\.password\)/);
  assert.doesNotMatch(risk.reason, /q7q7/);
});

test('the platform\'s own root realm journeys are admin logins, not journeys without authentication', () => {
  const detector = createSignalDetector();
  const common = { realm: '/', transactionId: 'svc-1/0', trackingIds: ['svc-1'] };
  detector.annotate(row({ ...common, eventName: 'AM-NODE-LOGIN-COMPLETED', entries: [{ info: { treeName: 'Internal', nodeType: 'ScriptedDecisionNode', nodeOutcome: 'True' } }] }));
  assert.deepEqual(ids(detector.annotate(row(login('svc', 'SUCCESSFUL', { ...common, entries: [{ info: { treeName: 'Internal' } }] })))), ['admin-login']);
});

// ── Service accounts ────────────────────────────────────────────────────
const SERVICE = '4925a738-48c8-4862-8a87-225d1bf58527';
const serviceLogin = (extra = {}) => login(SERVICE, 'SUCCESSFUL', {
  realm: '/', userId: `id=${SERVICE},ou=user,ou=am-config`, entries: [{ info: { treeName: 'FRServiceAccountInternal' } }], ...extra
});
const serviceCall = (ip, extra = {}) => ({ eventName: 'access', userId: SERVICE, roles: ['internal/role/openidm-svcacct'], client: { ip }, transactionId: `svc-${ip}/0`, ...extra });

test('a service account signing in is a low risk of its own, not an administrator', () => {
  assert.deepEqual(createSignalDetector().annotate(row(serviceLogin())).risks.map((risk) => [risk.id, risk.severity]), [['service-login', 'low']]);
});

test('only the platform journey and a matching ID make it a service account', () => {
  for (const extra of [{ entries: [{ info: { treeName: 'FRLogin' } }] }, { principal: ['jane.doe'] }, { userId: 'id=someone,ou=user,ou=am-config' }]) {
    assert.deepEqual(ids(createSignalDetector().annotate(row(serviceLogin(extra)))), ['admin-login']);
  }
});

test('a service account used from a second address is flagged once', () => {
  const detector = createSignalDetector();
  const from = (ip) => ids(detector.annotate(row(serviceCall(ip), { source: 'idm-access' })));

  assert.deepEqual([from('203.0.113.5'), from('10.1.2.3'), from('203.0.113.5')], [[], [], []], 'its usual address, and the platform inside');
  assert.deepEqual(from('198.51.100.7'), ['service-account-address']);
  assert.deepEqual(from('198.51.100.7'), []);
});

test('a person using two addresses is not a service account', () => {
  const detector = createSignalDetector();
  for (const ip of ['203.0.113.5', '198.51.100.7']) {
    assert.deepEqual(ids(detector.annotate(row(serviceCall(ip, { roles: ['internal/role/openidm-authorized'] }), { source: 'idm-access' }))), []);
  }
});

test('creating or deleting an account is not a password change', () => {
  const activity = (operation) => ids(createSignalDetector().annotate(row({ eventName: 'activity', operation, passwordChanged: true, objectId: 'managed/user/1' }, { source: 'idm-activity' })));
  assert.deepEqual([activity('CREATE'), activity('DELETE'), activity('PATCH')], [[], [], ['credential-change']]);
});

test('new addresses of a service account keep being flagged, lower once it has several', () => {
  const detector = createSignalDetector();
  const from = (ip) => detector.annotate(row(serviceCall(ip), { source: 'idm-access' })).risks.map((risk) => risk.severity);
  const seen = ['203.0.113.1', '203.0.113.2', '203.0.113.3', '203.0.113.4', '203.0.113.5', '203.0.113.5'].map(from);
  assert.deepEqual(seen, [[], ['medium'], ['medium'], ['low'], ['low'], []]);
});

test('failed logins that share one transaction ID still count one by one', () => {
  const detector = createSignalDetector();
  const last = Array.from({ length: 5 }, () => detector.annotate(row(login('jane.doe', 'FAILED', { transactionId: 'same-request-1/0' })))).pop();
  assert.ok(ids(last).includes('brute-force'));
});
