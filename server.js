require('dotenv').config({ quiet: true });

const path = require('node:path');
const { createSentinelServer, LOCAL_HOST } = require('./src/app');
const CredentialStore = require('./src/credentials/credentialStore');
const SavedTenants = require('./src/tenants/savedTenants');
const TenantRegistry = require('./src/tenants/tenantRegistry');
const { rememberIdentity } = require('./src/api/clientIdentity');

const PORT = process.env.PORT || 3333;

const tenantRegistry = new TenantRegistry();
rememberIdentity(path.join(path.dirname(tenantRegistry.filePath), 'client-key'));

const server = createSentinelServer({
  savedTenants: new SavedTenants({
    tenantRegistry,
    credentialStore: new CredentialStore()
  }),
  signals: {
    // OAuth client IDs that are known to be AI agents, comma separated.
    agentClientIds: (process.env.AI_AGENT_CLIENT_IDS || '').split(',').map((id) => id.trim()).filter(Boolean)
  }
});

server.listen(PORT, LOCAL_HOST, () => {
  console.log(`AIC Sentinel local-only service running at http://${LOCAL_HOST}:${PORT}`);
});
