require('dotenv').config();

const { createSentinelServer, LOCAL_HOST } = require('./src/app');
const CredentialStore = require('./src/credentials/credentialStore');
const SavedTenants = require('./src/tenants/savedTenants');
const TenantRegistry = require('./src/tenants/tenantRegistry');

const PORT = process.env.PORT || 3000;

const server = createSentinelServer({
  savedTenants: new SavedTenants({
    tenantRegistry: new TenantRegistry(),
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
