const express = require('express');
const { normalizeLogEntry, createNoiseFilter } = require('../logs/logEntries');
const { createSignalDetector } = require('../logs/signals');
const { traceTransaction, traceJourney } = require('../logs/trace');
const sources = require('../data/sources.json');
const categories = require('../data/categories.json');

const FORBIDDEN_CREDENTIAL_FIELDS = ['apiSecret', 'apiKey', 'origin', 'customHeaders'];

/**
 * Signals depend on the order things happened in, whatever order the tenant
 * returned them in. Annotate oldest first, then hand the rows back as they came.
 */
function annotateInTimeOrder(rows, detector) {
  const annotated = new Array(rows.length);
  detector.observe(rows);
  rows
    .map((row, index) => ({ index, time: Date.parse(row.timestamp) || 0 }))
    .sort((a, b) => a.time - b.time || a.index - b.index)
    .forEach(({ index }) => { annotated[index] = detector.annotate(rows[index]); });
  return annotated;
}

const MAX_SEARCHES_REMEMBERED = 20;

/**
 * One signal detector per history search, kept across its pages. A pattern
 * such as a slow brute force is then seen whole however many times "load
 * more" is pressed. A search without a cookie is a new search.
 */
function createSearchDetectors(signals) {
  const detectors = new Map();
  return (search, isFirstPage) => {
    const key = JSON.stringify(search);
    let detector = isFirstPage ? null : detectors.get(key);
    if (!detector) detector = createSignalDetector(signals);
    detectors.delete(key);
    detectors.set(key, detector); // most recently used last
    if (detectors.size > MAX_SEARCHES_REMEMBERED) detectors.delete(detectors.keys().next().value);
    return detector;
  };
}

function createRouter({ savedTenants, signals = {} }) {
  const router = express.Router();
  const detectorForSearch = createSearchDetectors(signals);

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

    const { tenantId, source, beginTime, endTime, transactionId, queryFilter, cookie, enabledNoiseCategories } = body;
    if (!tenantId) return res.status(400).json({ error: 'Missing tenantId' });
    if (!source) return res.status(400).json({ error: 'Missing source' });

    let client;
    try {
      client = await savedTenants.openClient(tenantId);
      const response = await client.query({ source, beginTime, endTime, transactionId, queryFilter, cookie });
      const data = response.data || {};
      const entries = (Array.isArray(data.result) ? data.result : [])
        .map((raw) => ({ raw, row: normalizeLogEntry(raw) }))
        .filter((entry) => entry.row);
      const detector = detectorForSearch([tenantId, source, beginTime, endTime, transactionId, queryFilter], !cookie);
      const annotated = annotateInTimeOrder(entries.map((entry) => entry.row), detector);
      // Noise is hidden as in the live tail: unless the row carries a risk.
      const isNoise = createNoiseFilter(enabledNoiseCategories);
      const result = annotated.filter((row, index) => row.risks.length > 0 || !isNoise(entries[index].raw));
      res.json({ ...data, result, hiddenAsNoise: annotated.length - result.length });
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

  // A whole journey, by the tracking ID of its authentication session:
  // { journeyId, events, steps, requests, summary, truncated } (see src/logs/trace.js).
  router.post('/logs/journey', async (req, res) => {
    const body = req.body || {};
    if (FORBIDDEN_CREDENTIAL_FIELDS.some((field) => Object.hasOwn(body, field))) {
      return res.status(400).json({ error: 'Browser credentials and custom headers are not accepted' });
    }

    const { tenantId, trackingId, beginTime, endTime } = body;
    if (!tenantId) return res.status(400).json({ error: 'Missing tenantId' });
    if (typeof trackingId !== 'string' || !trackingId.trim()) {
      return res.status(400).json({ error: 'Missing trackingId' });
    }

    let client;
    try {
      client = await savedTenants.openClient(tenantId);
      res.json(await traceJourney(client, { trackingId, beginTime, endTime, signals }));
    } catch (error) {
      res.status(400).json({ error: error.message || 'Journey trace failed' });
    } finally {
      client?.destroy();
    }
  });

  return router;
}

module.exports = { createRouter };
