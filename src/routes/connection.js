const express = require('express');

/**
 * HTTP translation for saved tenants. All behaviour lives in SavedTenants;
 * this router only maps requests to its methods and errors to responses.
 */
function createRouter({ savedTenants }) {
  const router = express.Router();

  router.get('/tenants', (_req, res) => {
    res.json({ tenants: savedTenants.list(), keychain: savedTenants.keychainStatus() });
  });

  router.post('/tenants', async (req, res) => {
    const body = req.body || {};
    if (Object.hasOwn(body, 'customHeaders')) {
      return res.status(400).json({ success: false, error: 'Custom headers are not accepted' });
    }

    try {
      const { name, origin, apiKey, apiSecret, approveCustomDomain } = body;
      const tenant = await savedTenants.onboard({ name, origin, apiKey, apiSecret, approveCustomDomain });
      res.json({ success: true, tenant, keychain: savedTenants.keychainStatus() });
    } catch (error) {
      res.status(400).json({ success: false, error: error.message || 'Connection failed' });
    }
  });

  router.post('/tenants/:tenantId/test', async (req, res) => {
    try {
      await savedTenants.checkConnection(req.params.tenantId);
      res.json({ success: true });
    } catch (error) {
      res.status(400).json({ success: false, error: error.message || 'Connection failed' });
    }
  });

  router.delete('/tenants/:tenantId', (req, res) => {
    try {
      savedTenants.forget(req.params.tenantId);
      res.json({ success: true, removed: true });
    } catch (error) {
      if (error.code === 'unknown_tenant') {
        return res.status(404).json({ success: false, error: error.message });
      }
      res.status(500).json({ success: false, error: `Unable to forget tenant: ${error.message}` });
    }
  });

  return router;
}

module.exports = { createRouter };
