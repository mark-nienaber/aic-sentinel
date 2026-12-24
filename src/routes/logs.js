const express = require('express');
const { normalizeLogEntry } = require('../logs/logEntries');
const sources = require('../data/sources.json');
const categories = require('../data/categories.json');

const FORBIDDEN_CREDENTIAL_FIELDS = ['apiSecret', 'apiKey', 'origin', 'customHeaders'];

function createRouter({ savedTenants }) {
  const router = express.Router();

  router.get('/config', (_req, res) => {
    res.json({
      pollFrequency: parseInt(process.env.POLL_FREQUENCY, 10) || 10,
      maxLogBuffer: parseInt(process.env.MAX_LOG_BUFFER, 10) || 5000
    });
  });

  router.get('/sources', (_req, res) => res.json(sources));
  router.get('/categories', (_req, res) => res.json(categories));

  // Responds with the tenant's paging fields and `result` as display rows
  // (see normalizeLogEntry), the same rows the live tail sends.
  router.post('/logs/search', async (req, res) => {
    const body = req.body || {};
    if (FORBIDDEN_CREDENTIAL_FIELDS.some((field) => Object.hasOwn(body, field))) {
      return res.status(400).json({ error: 'Browser credentials and custom headers are not accepted' });
    }

    const { tenantId, source, beginTime, endTime, transactionId, queryFilter, cookie } = body;
    if (!tenantId) return res.status(400).json({ error: 'Missing tenantId' });
    if (!source) return res.status(400).json({ error: 'Missing source' });

    let client;
    try {
      client = await savedTenants.openClient(tenantId);
      const response = await client.query({ source, beginTime, endTime, transactionId, queryFilter, cookie });
      const data = response.data || {};
      const rows = Array.isArray(data.result) ? data.result.map(normalizeLogEntry).filter(Boolean) : [];
      res.json({ ...data, result: rows });
    } catch (error) {
      res.status(400).json({ error: error.message || 'Search failed' });
    } finally {
      client?.destroy();
    }
  });

  return router;
}

module.exports = { createRouter };
