const test = require('node:test');
const assert = require('node:assert/strict');
const WebSocket = require('ws');
const { createSentinelServer, LOCAL_HOST } = require('../../src/app');

// The assembled service, on a real loopback port, with a stand-in for saved tenants.
async function withServer(savedTenants, run) {
  const server = createSentinelServer({ savedTenants });
  await new Promise((resolve) => server.listen(0, LOCAL_HOST, resolve));
  const base = `http://${LOCAL_HOST}:${server.address().port}`;
  try {
    return await run(base);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
}

const noTenants = {
  list: () => [],
  keychainStatus: () => ({ persistent: true, message: null }),
  openClient: async () => { throw new Error('Unknown tenant'); }
};

function socketOutcome(url, origin) {
  return new Promise((resolve) => {
    const ws = new WebSocket(url, { origin });
    ws.on('open', () => { ws.close(); resolve('open'); });
    ws.on('error', () => resolve('refused'));
  });
}

test('serves the UI and the API to the local browser with a content security policy', async () => {
  await withServer(noTenants, async (base) => {
    const page = await fetch(base);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
    assert.match(await page.text(), /AIC Sentinel/);

    const tenants = await fetch(`${base}/api/tenants`, { headers: { origin: base } });
    assert.deepEqual(await tenants.json(), { tenants: [], keychain: { persistent: true, message: null } });
  });
});

test('refuses API requests that come from another site', async () => {
  await withServer(noTenants, async (base) => {
    const response = await fetch(`${base}/api/tenants`, { headers: { origin: 'https://evil.example' } });
    assert.equal(response.status, 403);
  });
});

test('accepts the tail socket only from its own page and only on its own path', async () => {
  await withServer(noTenants, async (base) => {
    const ws = base.replace('http', 'ws');
    assert.equal(await socketOutcome(`${ws}/ws/tail`, base), 'open');
    assert.equal(await socketOutcome(`${ws}/ws/tail`, 'https://evil.example'), 'refused');
    assert.equal(await socketOutcome(`${ws}/ws/tail`, undefined), 'refused');
    assert.equal(await socketOutcome(`${ws}/ws/other`, base), 'refused');
  });
});

test('the tail socket is wired to saved tenants', async () => {
  await withServer(noTenants, async (base) => {
    const ws = new WebSocket(`${base.replace('http', 'ws')}/ws/tail`, { origin: base });
    const reply = await new Promise((resolve, reject) => {
      ws.on('open', () => ws.send(JSON.stringify({ type: 'connect', tenantId: 'nope' })));
      ws.on('message', (data) => resolve(JSON.parse(data)));
      ws.on('error', reject);
    });
    ws.close();

    assert.deepEqual(reply, { type: 'error', error: 'Unknown tenant' });
  });
});
