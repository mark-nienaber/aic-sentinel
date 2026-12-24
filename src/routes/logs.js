const express = require('express');
const { normalizeLogEntry } = require('../logs/logEntries');
const { createSignalDetector } = require('../logs/signals');
const { traceTransaction } = require('../logs/trace');
const sources = require('../data/sources.json');
const categories = require('../data/categories.json');

const FORBIDDEN_CREDENTIAL_FIELDS = ['apiSecret', 'apiKey', 'origin', 'customHeaders'];

/**
 * Signals depend on the order things happened in, whatever order the tenant
 * returned them in. Annotate oldest first, then hand the rows back as they came.
 */
function annotateInTimeOrder(rows, detector) {
  const annotated = new Array(rows.length);
  rows
    .map((row, index) => ({ index, time: Date.parse(row.timestamp) || 0 }))
    .sort((a, b) => a.time - b.time || a.index - b.index)
    .forEach(({ index }) => { annotated[index] = detector.annotate(rows[index]); });
  return annotated;
}

function createRouter({ savedTenants, signals = {} }) {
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
  // (see normalizeLogEntry) carrying risks and actor (see createSignalDetector),
  // the same rows the live tail sends.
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
      const rows = (Array.isArray(data.result) ? data.result : []).map(normalizeLogEntry).filter(Boolean);
      res.json({ ...data, result: annotateInTimeOrder(rows, createSignalDetector(signals)) });
    } catch (error) {
      res.status(400).json({ error: error.message || 'Search failed' });
    } finally {
      client?.destroy();
    }
  });

  // One request end to end: { traceId, events, summary, truncated } (see src/logs/trace.js).
  router.post('/logs/trace', async (req, res) => {
    const body = req.body || {};
    if (FORBIDDEN_CREDENTIAL_FIELDS.some((field) => Object.hasOwn(body, field))) {
      return res.status(400).json({ error: 'Browser credentials and custom headers are not accepted' });
    }

    const { tenantId, transactionId, beginTime, endTime } = body;
    if (!tenantId) return res.status(400).json({ error: 'Missing tenantId' });
    if (typeof transactionId !== 'string' || !transactionId.trim()) {
      return res.status(400).json({ error: 'Missing transactionId' });
    }

    let client;
    try {
      client = await savedTenants.openClient(tenantId);
      res.json(await traceTransaction(client, { transactionId, beginTime, endTime, signals }));
    } catch (error) {
      res.status(400).json({ error: error.message || 'Trace failed' });
    } finally {
      client?.destroy();
    }
  });

  return router;
}

module.exports = { createRouter };
