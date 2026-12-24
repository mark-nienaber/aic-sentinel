const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const SavedTenants = require('../../src/tenants/savedTenants');
const TenantRegistry = require('../../src/tenants/tenantRegistry');
const CredentialStore = require('../../src/credentials/credentialStore');
const { LogApiError } = require('../../src/api/logClient');

const publicLookup = async () => [{ address: '18.202.1.10', family: 4 }];

// Real registry (temp file) and real credential store (in-memory keychain);
// only the network edges are replaced: DNS and the tenant's log API.
function setup({ lookup = publicLookup, testConnection = async () => {}, keychainFails = false } = {}) {
  const keychain = new Map();
  class Entry {
    constructor(service, account) { this.key = `${service}:${account}`; }
    setPassword(value) {
      if (keychainFails) throw new Error('keychain locked');
      keychain.set(this.key, value);
    }
    getPassword() {
      if (!keychain.has(this.key)) throw new Error('No entry');
      return keychain.get(this.key);
    }
    deletePassword() { keychain.delete(this.key); }
  }

  const clients = [];
  class FakeLogClient {
    constructor(options) {
      this.options = options;
      this.destroyed = false;
      clients.push(this);
    }
    async testConnection() { return testConnection(this.options); }
    destroy() { this.destroyed = true; }
  }

  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'aic-sentinel-'));
  const filePath = path.join(directory, 'tenants.json');
  const savedTenants = new SavedTenants({
    tenantRegistry: new TenantRegistry({ filePath }),
    credentialStore: new CredentialStore({ EntryClass: Entry, serviceName: 'test' }),
    lookup,
    LogClientClass: FakeLogClient
  });
  return { savedTenants, clients, keychain, filePath };
}

const submission = { origin: 'https://tenant.forgeblocks.com', apiKey: 'key-id', apiSecret: 'secret' };

test('onboarding saves a tenant that can then be listed and opened', async () => {
  const { savedTenants, clients } = setup();

  const tenant = await savedTenants.onboard({ ...submission, name: 'Development' });

  assert.equal(tenant.name, 'Development');
  assert.equal(tenant.origin, 'https://tenant.forgeblocks.com');
  assert.equal(tenant.approvedCustomDomain, false);
  assert.deepEqual(savedTenants.list(), [tenant]);

  const client = await savedTenants.openClient(tenant.id);
  assert.equal(client.options.origin, 'https://tenant.forgeblocks.com');
  assert.equal(client.options.apiKey, 'key-id');
  assert.equal(client.options.apiSecret, 'secret');
  assert.equal(typeof client.options.lookup, 'function');
  assert.equal(client.destroyed, false);
  assert.equal(clients[0].destroyed, true, 'the client used to test the connection is released');
});

test('the tenant profile never carries key material, in memory or on disk', async () => {
  const { savedTenants, filePath } = setup();

  const tenant = await savedTenants.onboard(submission);

  for (const text of [JSON.stringify(tenant), JSON.stringify(savedTenants.list()), fs.readFileSync(filePath, 'utf8')]) {
    assert.equal(text.includes('key-id'), false);
    assert.equal(text.includes('secret'), false);
  }
});

test('a tenant with no name is named after its hostname', async () => {
  const { savedTenants } = setup();
  const tenant = await savedTenants.onboard(submission);
  assert.equal(tenant.name, 'tenant.forgeblocks.com');
});

test('onboarding requires origin, API key and secret', async () => {
  const { savedTenants } = setup();
  for (const missing of ['origin', 'apiKey', 'apiSecret']) {
    await assert.rejects(
      () => savedTenants.onboard({ ...submission, [missing]: '' }),
      (error) => error.code === 'invalid' && /Missing required fields/.test(error.message)
    );
  }
  assert.deepEqual(savedTenants.list(), []);
});

test('a custom domain is onboarded only with explicit approval, and stays approved', async () => {
  const { savedTenants } = setup();
  const custom = { ...submission, origin: 'https://logs.example.com' };

  await assert.rejects(() => savedTenants.onboard(custom), /requires explicit local approval/);
  assert.deepEqual(savedTenants.list(), []);

  const tenant = await savedTenants.onboard({ ...custom, approveCustomDomain: true });
  assert.equal(tenant.approvedCustomDomain, true);
  const client = await savedTenants.openClient(tenant.id);
  assert.equal(client.options.origin, 'https://logs.example.com');
});

test('nothing is saved when the tenant rejects the credentials', async () => {
  const { savedTenants, clients, keychain } = setup({
    testConnection: async () => {
      throw new LogApiError({ kind: 'unauthorized', statusCode: 401, message: 'Invalid API key or secret (401 Unauthorized)' });
    }
  });

  await assert.rejects(() => savedTenants.onboard(submission), /Invalid API key or secret/);

  assert.deepEqual(savedTenants.list(), []);
  assert.equal(keychain.size, 0);
  assert.equal(clients[0].destroyed, true);
});

test('nothing is saved when the origin resolves to a private address', async () => {
  const { savedTenants, clients } = setup({ lookup: async () => [{ address: '10.0.0.5', family: 4 }] });

  await assert.rejects(() => savedTenants.onboard(submission), /public IP/);

  assert.deepEqual(savedTenants.list(), []);
  assert.equal(clients.length, 0, 'no request is made to an unvalidated origin');
});

test('when the keychain is unavailable the tenant still works for this run', async () => {
  const { savedTenants } = setup({ keychainFails: true });

  const tenant = await savedTenants.onboard(submission);
  const client = await savedTenants.openClient(tenant.id);

  assert.equal(client.options.apiSecret, 'secret');
  assert.equal(savedTenants.keychainStatus().persistent, false);
  assert.match(savedTenants.keychainStatus().message, /keychain unavailable/);
});

test('the origin is re-validated every time a client is opened', async () => {
  let answer = [{ address: '18.202.1.10', family: 4 }];
  const { savedTenants } = setup({ lookup: async () => answer });
  const tenant = await savedTenants.onboard(submission);

  answer = [{ address: '127.0.0.1', family: 4 }];

  await assert.rejects(() => savedTenants.openClient(tenant.id), /public IP/);
});

test('opening an unknown tenant fails as unknown_tenant', async () => {
  const { savedTenants } = setup();
  await assert.rejects(
    () => savedTenants.openClient('nope'),
    (error) => error.code === 'unknown_tenant' && error.message === 'Unknown tenant'
  );
});

test('opening a tenant whose credentials are gone fails as no_credentials', async () => {
  const { savedTenants, keychain } = setup();
  const tenant = await savedTenants.onboard(submission);
  keychain.clear();

  await assert.rejects(
    () => savedTenants.openClient(tenant.id),
    (error) => error.code === 'no_credentials' && error.message === 'No saved credentials for tenant'
  );
});

test('forgetting a tenant removes its profile and its credentials', async () => {
  const { savedTenants, keychain } = setup();
  const tenant = await savedTenants.onboard(submission);

  savedTenants.forget(tenant.id);

  assert.deepEqual(savedTenants.list(), []);
  assert.equal(keychain.size, 0);
  await assert.rejects(() => savedTenants.openClient(tenant.id), /Unknown tenant/);
});

test('forgetting an unknown tenant fails as unknown_tenant', () => {
  const { savedTenants } = setup();
  assert.throws(() => savedTenants.forget('nope'), (error) => error.code === 'unknown_tenant');
});

test('checking a saved tenant reports the tenant API failure and releases the client', async () => {
  let fail = false;
  const { savedTenants, clients } = setup({
    testConnection: async () => {
      if (fail) throw new LogApiError({ kind: 'forbidden', statusCode: 403, message: 'Access denied (403 Forbidden)' });
    }
  });
  const tenant = await savedTenants.onboard(submission);

  await savedTenants.checkConnection(tenant.id);
  fail = true;
  await assert.rejects(() => savedTenants.checkConnection(tenant.id), /Access denied/);

  assert.equal(clients.every((client) => client.destroyed), true);
});
