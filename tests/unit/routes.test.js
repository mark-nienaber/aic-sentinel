const test = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const connectionRoutes = require('../../src/routes/connection');
const logRoutes = require('../../src/routes/logs');
const { TenantError } = require('../../src/tenants/savedTenants');

// The routers only translate HTTP to SavedTenants, so they are tested against
// a stand-in for it. SavedTenants' own behaviour is covered in savedTenants.test.js.
async function call(savedTenants, method, path, body, signals) {
  const app = express();
  app.use(express.json());
  app.use(connectionRoutes.createRouter({ savedTenants }));
  app.use(logRoutes.createRouter({ savedTenants, signals }));
  const server = app.listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  try {
    const response = await fetch(`http://127.0.0.1:${server.address().port}${path}`, {
      method,
      headers: { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body)
    });
    return { status: response.status, body: await response.json() };
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

const keychain = { persistent: true, message: null };
const profile = { id: 'tenant-1', name: 'Dev', origin: 'https://tenant.forgeblocks.com', approvedCustomDomain: false };

test('lists saved tenants with the keychain status', async () => {
  const result = await call({ list: () => [profile], keychainStatus: () => keychain }, 'GET', '/tenants');
  assert.deepEqual(result, { status: 200, body: { tenants: [profile], keychain } });
});

test('onboarding responds with the profile and never echoes key material', async () => {
  let received;
  const result = await call({
    onboard: async (submission) => { received = submission; return profile; },
    keychainStatus: () => keychain
  }, 'POST', '/tenants', { origin: profile.origin, apiKey: 'key-id', apiSecret: 'secret', approveCustomDomain: true, extra: 'ignored' });

  assert.equal(result.status, 200);
  assert.deepEqual(result.body, { success: true, tenant: profile, keychain });
  assert.deepEqual(received, { name: undefined, origin: profile.origin, apiKey: 'key-id', apiSecret: 'secret', approveCustomDomain: true });
  assert.equal(JSON.stringify(result.body).includes('key-id'), false);
  assert.equal(JSON.stringify(result.body).includes('secret'), false);
});

test('onboarding rejects custom headers before anything else happens', async () => {
  let onboarded = false;
  const result = await call({ onboard: async () => { onboarded = true; } }, 'POST', '/tenants', {
    origin: profile.origin, apiKey: 'key-id', apiSecret: 'secret', customHeaders: {}
  });
  assert.equal(result.status, 400);
  assert.equal(onboarded, false);
});

test('an onboarding failure is reported with its message', async () => {
  const result = await call({
    onboard: async () => { throw new Error('Invalid API key or secret (401 Unauthorized)'); }
  }, 'POST', '/tenants', { origin: profile.origin, apiKey: 'key-id', apiSecret: 'secret' });
  assert.deepEqual(result, { status: 400, body: { success: false, error: 'Invalid API key or secret (401 Unauthorized)' } });
});

test('testing a saved tenant reports success or the failure message', async () => {
  const ok = await call({ checkConnection: async () => {} }, 'POST', '/tenants/tenant-1/test');
  assert.deepEqual(ok, { status: 200, body: { success: true } });

  const failed = await call({
    checkConnection: async () => { throw new TenantError('no_credentials', 'No saved credentials for tenant'); }
  }, 'POST', '/tenants/tenant-1/test');
  assert.deepEqual(failed, { status: 400, body: { success: false, error: 'No saved credentials for tenant' } });
});

test('forgetting maps an unknown tenant to 404 and any other failure to 500', async () => {
  let forgotten;
  const ok = await call({ forget: (id) => { forgotten = id; } }, 'DELETE', '/tenants/tenant-1');
  assert.deepEqual(ok, { status: 200, body: { success: true, removed: true } });
  assert.equal(forgotten, 'tenant-1');

  const unknown = await call({ forget: () => { throw new TenantError('unknown_tenant', 'Unknown tenant'); } }, 'DELETE', '/tenants/nope');
  assert.deepEqual(unknown, { status: 404, body: { success: false, error: 'Unknown tenant' } });

  const broken = await call({ forget: () => { throw new Error('keychain locked'); } }, 'DELETE', '/tenants/tenant-1');
  assert.deepEqual(broken, { status: 500, body: { success: false, error: 'Unable to forget tenant: keychain locked' } });
});

test('history search returns display rows and releases the client', async () => {
  let destroyed = false;
  let query;
  const savedTenants = {
    openClient: async (tenantId) => ({
      query: async (params) => {
        query = { tenantId, ...params };
        return { data: {
          result: [
            { timestamp: '2026-01-01T00:00:00Z', source: 'am-core', type: 'text/plain', payload: 'Server started' },
            { timestamp: '2026-01-01T00:00:01Z' }
          ],
          pagedResultsCookie: 'next',
          resultCount: 2
        } };
      },
      destroy() { destroyed = true; }
    })
  };

  const result = await call(savedTenants, 'POST', '/logs/search', { tenantId: 'tenant-1', source: 'am-core', cookie: 'page-2' });

  assert.equal(result.status, 200);
  assert.equal(result.body.pagedResultsCookie, 'next');
  assert.equal(result.body.result.length, 1, 'entries without a payload are dropped');
  assert.equal(result.body.result[0].message, 'Server started');
  assert.equal(result.body.result[0].logger, 'text/plain');
  assert.equal(query.tenantId, 'tenant-1');
  assert.equal(query.cookie, 'page-2');
  assert.equal(destroyed, true);
});

test('history search refuses browser-supplied credentials and requires tenant and source', async () => {
  let opened = false;
  const savedTenants = { openClient: async () => { opened = true; } };

  for (const body of [
    { tenantId: 'tenant-1', source: 'am-core', apiSecret: 'x' },
    { tenantId: 'tenant-1', source: 'am-core', origin: 'https://evil.example' },
    { source: 'am-core' },
    { tenantId: 'tenant-1' }
  ]) {
    const result = await call(savedTenants, 'POST', '/logs/search', body);
    assert.equal(result.status, 400);
    assert.ok(result.body.error);
  }
  assert.equal(opened, false);
});

test('a history search failure is reported with its message and still releases the client', async () => {
  let destroyed = false;
  const result = await call({
    openClient: async () => ({
      query: async () => { throw new Error('Access denied (403 Forbidden)'); },
      destroy() { destroyed = true; }
    })
  }, 'POST', '/logs/search', { tenantId: 'tenant-1', source: 'am-core' });

  assert.deepEqual(result, { status: 400, body: { error: 'Access denied (403 Forbidden)' } });
  assert.equal(destroyed, true);
});

test('history search tolerates a tenant that answers with an empty body', async () => {
  const result = await call({
    openClient: async () => ({ query: async () => ({ data: null }), destroy() {} })
  }, 'POST', '/logs/search', { tenantId: 'tenant-1', source: 'am-core' });

  assert.deepEqual(result, { status: 200, body: { result: [] } });
});

const configChange = {
  timestamp: '2026-12-24T10:00:00.000Z', source: 'am-config', type: 'application/json',
  payload: { eventName: 'AM-CONFIG-CHANGE', operation: 'MODIFY', objectId: 'ou=journeys', transactionId: 'abc-12345/1' }
};
const tokenRequest = {
  timestamp: '2026-12-24T09:59:59.000Z', source: 'am-access', type: 'application/json',
  payload: {
    eventName: 'AM-ACCESS-ATTEMPT', transactionId: 'abc-12345/0',
    http: { request: { method: 'POST', path: '/am/oauth2/access_token', headers: {} } },
    request: { detail: { client_id: 'ops-agent', grant_type: 'client_credentials' } }
  }
};

test('history search rows carry risks and the actor', async () => {
  const result = await call({
    openClient: async () => ({ query: async () => ({ data: { result: [tokenRequest, configChange] } }), destroy() {} })
  }, 'POST', '/logs/search', { tenantId: 'tenant-1', source: 'am-everything' }, { agentClientIds: ['ops-agent'] });

  const [first, second] = result.body.result;
  assert.deepEqual([first.actor.kind, first.actor.confidence], ['ai-agent', 'declared']);
  assert.deepEqual(first.risks, []);
  assert.deepEqual(second.risks.map((risk) => risk.id), ['agent-privileged-action', 'config-change']);
});

test('tracing returns one request as a timeline with a summary, and releases the client', async () => {
  let destroyed = false;
  let query;
  const result = await call({
    openClient: async () => ({
      query: async (params) => { query = params; return { data: { result: [configChange, tokenRequest], pagedResultsCookie: null } }; },
      destroy() { destroyed = true; }
    })
  }, 'POST', '/logs/trace', { tenantId: 'tenant-1', transactionId: 'abc-12345/1', beginTime: '2026-12-24T09:00:00Z', endTime: '2026-12-24T11:00:00Z' });

  assert.equal(result.status, 200);
  assert.equal(result.body.traceId, 'abc-12345');
  assert.equal(result.body.truncated, false);
  assert.deepEqual(result.body.events.map((event) => event.offsetMs), [0, 1000]);
  assert.equal(result.body.summary.eventCount, 2);
  assert.equal(result.body.summary.durationMs, 1000);
  assert.deepEqual(query, {
    source: 'am-everything,idm-everything,environment-access', transactionId: 'abc-12345/1',
    beginTime: '2026-12-24T09:00:00Z', endTime: '2026-12-24T11:00:00Z', cookie: undefined
  });
  assert.equal(destroyed, true);
});

test('tracing requires a tenant and a transaction ID and refuses browser credentials', async () => {
  let opened = false;
  const savedTenants = { openClient: async () => { opened = true; } };

  for (const body of [
    { transactionId: 'abc-12345' },
    { tenantId: 'tenant-1' },
    { tenantId: 'tenant-1', transactionId: '   ' },
    { tenantId: 'tenant-1', transactionId: 'abc-12345', apiKey: 'x' }
  ]) {
    const result = await call(savedTenants, 'POST', '/logs/trace', body);
    assert.equal(result.status, 400);
    assert.ok(result.body.error);
  }
  assert.equal(opened, false);
});

test('a trace failure is reported with its message', async () => {
  const result = await call({
    openClient: async () => { throw new Error('No saved credentials for tenant'); }
  }, 'POST', '/logs/trace', { tenantId: 'tenant-1', transactionId: 'abc-12345' });

  assert.deepEqual(result, { status: 400, body: { error: 'No saved credentials for tenant' } });
});

test('history search finds patterns whatever order the tenant returns entries in', async () => {
  const failed = (n) => ({
    timestamp: new Date(Date.parse('2026-12-24T10:00:00Z') + n * 1000).toISOString(), source: 'am-authentication', type: 'application/json',
    payload: { eventName: 'AM-TREE-LOGIN-COMPLETED', principal: ['jane.doe'], realm: '/alpha', result: 'FAILED', transactionId: `hist-${n}/0` }
  });
  const success = { ...failed(6), payload: { ...failed(6).payload, result: 'SUCCESSFUL' } };
  const newestFirst = [success, failed(5), failed(4), failed(3), failed(2), failed(1)];

  const result = await call({
    openClient: async () => ({ query: async () => ({ data: { result: newestFirst } }), destroy() {} })
  }, 'POST', '/logs/search', { tenantId: 'tenant-1', source: 'am-authentication' });

  const rows = result.body.result;
  assert.deepEqual(rows.map((row) => row.timestamp), newestFirst.map((entry) => entry.timestamp), 'rows come back in the tenant\'s order');
  assert.deepEqual(rows[0].risks.map((risk) => risk.id), ['login-after-failures']);
  assert.deepEqual(rows[1].risks.map((risk) => risk.id), ['brute-force', 'failed-login']);
  assert.deepEqual(rows[5].risks.map((risk) => risk.id), ['failed-login']);
});
