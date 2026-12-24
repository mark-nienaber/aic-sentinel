const { createHash } = require('crypto');
const RateLimiter = require('../api/rateLimiter');
const { normalizeLogEntry, createNoiseFilter } = require('../logs/logEntries');
const { createSignalDetector } = require('../logs/signals');

const OPEN = 1;
const DEFAULT_SOURCES = ['am-everything', 'idm-everything'];
const DEFAULT_POLL_SECONDS = 10;
const MIN_POLL_SECONDS = 2;
const MAX_POLL_SECONDS = 300;
const MAX_DELIVERED_KEYS = 10_000; // ten full pages
const CREDENTIAL_FIELDS = ['apiKey', 'apiSecret', 'origin', 'customHeaders'];

function entryKey(raw) {
  return createHash('sha1').update(JSON.stringify(raw)).digest('base64');
}

function pollMilliseconds(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value) || value <= 0) return DEFAULT_POLL_SECONDS * 1000;
  return Math.min(Math.max(value, MIN_POLL_SECONDS), MAX_POLL_SECONDS) * 1000;
}

function sourceList(sources) {
  const valid = Array.isArray(sources)
    ? sources.filter((source) => typeof source === 'string' && /^[a-z0-9-]+$/i.test(source))
    : [];
  return (valid.length > 0 ? valid : DEFAULT_SOURCES).join(',');
}

/**
 * One live tail over one WebSocket.
 *
 * Browser -> server messages:
 *   { type: 'connect', tenantId }                         -> 'connected' | 'error'
 *   { type: 'start_tail', sources?, pollFrequency?, enabledNoiseCategories? }
 *   { type: 'update_filters', enabledNoiseCategories }
 *   { type: 'stop_tail' }
 * Server -> browser messages:
 *   { type: 'connected', tenantId }
 *   { type: 'logs', logs, rateLimit, resultCount, pollStats }
 *     (logs are display rows with `risks` and `actor`, see src/logs/signals.js)
 *   { type: 'error', error }
 *
 * `openClient(tenantId)` resolves a LogClient. The manager owns every client it
 * is given: it keeps one across stop/start and destroys it when replaced or
 * when the socket closes.
 */
class TailManager {
  constructor(ws, { openClient, signals = {}, setTimer = setTimeout, clearTimer = clearTimeout } = {}) {
    this.ws = ws;
    this._openClient = openClient;
    this._signalOptions = signals;
    this._signals = createSignalDetector(signals);
    this._setTimer = setTimer;
    this._clearTimer = clearTimer;

    this._client = null;
    this._connectGeneration = 0;
    this._rateLimiter = new RateLimiter();
    this._isNoise = createNoiseFilter([]);
    this._polling = false;
    this._pollRun = 0;
    this._pollTimer = null;
    this._abortController = null;
    this._cookie = null;
    this._delivered = new Set();
    this._sources = sourceList();
    this._pollFrequency = DEFAULT_POLL_SECONDS * 1000;
    this._stats = { pollCount: 0, consecutiveEmpties: 0, errors: 0, lastDurationMs: 0, totalDurationMs: 0 };

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        msg = null;
      }
      if (!msg || Array.isArray(msg) || typeof msg !== 'object') {
        this._send({ type: 'error', error: 'Invalid message format' });
        return;
      }
      this.handleMessage(msg).catch(() => {
        this._send({ type: 'error', error: 'Invalid message format' });
      });
    });

    ws.on('close', () => this.close());
    ws.on('error', () => this.close());
  }

  async handleMessage(msg) {
    switch (msg.type) {
      case 'connect':
        await this._connect(msg);
        break;

      case 'start_tail':
        if (!this._client) {
          this._send({ type: 'error', error: 'Not connected' });
          break;
        }
        if (msg.enabledNoiseCategories) this._isNoise = createNoiseFilter(msg.enabledNoiseCategories);
        this._pollFrequency = pollMilliseconds(msg.pollFrequency);
        this._sources = sourceList(msg.sources);
        this._cookie = null;
        this._delivered = new Set();
        this._signals = createSignalDetector(this._signalOptions);
        this._startPolling();
        break;

      case 'stop_tail':
        this._stopPolling();
        break;

      case 'update_filters':
        if (msg.enabledNoiseCategories) this._isNoise = createNoiseFilter(msg.enabledNoiseCategories);
        break;

      default:
        this._send({ type: 'error', error: 'Unknown message type' });
    }
  }

  /** Stop everything and release the tenant client. Safe to call repeatedly. */
  close() {
    this._connectGeneration++;
    this._stopPolling();
    this._releaseClient();
  }

  async _connect(msg) {
    if (CREDENTIAL_FIELDS.some((field) => Object.hasOwn(msg, field))) {
      this._send({ type: 'error', error: 'Browser credentials are not accepted; select a saved tenant' });
      return;
    }
    if (typeof msg.tenantId !== 'string' || !msg.tenantId.trim()) {
      this._send({ type: 'error', error: 'A saved tenant is required' });
      return;
    }
    if (typeof this._openClient !== 'function') {
      this._send({ type: 'error', error: 'Tenant connection service unavailable' });
      return;
    }

    // Only the most recent connect may win, whatever order they complete in.
    const generation = ++this._connectGeneration;
    const isCurrent = () => generation === this._connectGeneration && this.ws.readyState === OPEN;

    let client;
    try {
      client = await this._openClient(msg.tenantId);
    } catch (error) {
      if (isCurrent()) this._send({ type: 'error', error: error.message || 'Connection failed' });
      return;
    }

    if (!isCurrent()) {
      client?.destroy?.();
      return;
    }

    this._stopPolling();
    this._releaseClient();
    this._client = client;
    this._send({ type: 'connected', tenantId: msg.tenantId });
  }

  _releaseClient() {
    this._client?.destroy?.();
    this._client = null;
  }

  _startPolling() {
    this._stopPolling();
    this._polling = true;
    void this._poll(++this._pollRun);
  }

  _stopPolling() {
    this._polling = false;
    this._pollRun++;
    if (this._pollTimer) {
      this._clearTimer(this._pollTimer);
      this._pollTimer = null;
    }
    if (this._abortController) {
      this._abortController.abort();
      this._abortController = null;
    }
  }

  _schedule(run, delayMs) {
    this._pollTimer = this._setTimer(() => {
      this._pollTimer = null;
      void this._poll(run);
    }, delayMs);
  }

  async _poll(run) {
    const isCurrent = () => this._polling && run === this._pollRun;
    if (!isCurrent() || this.ws.readyState !== OPEN) return;

    const abortController = new AbortController();
    this._abortController = abortController;
    let delayMs = null;

    try {
      const result = await this._client.tail(this._sources, this._cookie, abortController.signal);
      if (!isCurrent()) return;

      this._rateLimiter.update(result.rateLimit || {});
      const data = result.data || {};
      if (data.pagedResultsCookie) this._cookie = data.pagedResultsCookie;

      const entries = this._newEntries(data.result);
      const logs = this._rows(entries);
      const stats = this._stats;
      stats.pollCount++;
      stats.lastDurationMs = result.durationMs || 0;
      stats.totalDurationMs += stats.lastDurationMs;
      // Empty means the tenant had nothing new, not that everything was filtered as noise.
      const isEmpty = entries.length === 0;
      stats.consecutiveEmpties = isEmpty ? stats.consecutiveEmpties + 1 : 0;

      this._send({
        type: 'logs',
        logs,
        rateLimit: this._rateLimiter.getStatus(),
        resultCount: data.resultCount,
        pollStats: {
          pollCount: stats.pollCount,
          durationMs: stats.lastDurationMs,
          avgDurationMs: Math.round(stats.totalDurationMs / stats.pollCount),
          consecutiveEmpties: stats.consecutiveEmpties,
          errors: stats.errors
        }
      });
    } catch (error) {
      // An abort, or anything that lands after a stop, is not worth reporting.
      if (!isCurrent() || error?.kind === 'aborted') return;
      this._stats.errors++;

      if (error?.kind === 'rate_limited') {
        const retryAfter = error.retryAfter || 60;
        this._rateLimiter.update(error.rateLimit || {});
        this._send({ type: 'error', error: `Rate limited — retrying in ${retryAfter}s` });
        delayMs = retryAfter * 1000;
      } else {
        this._send({ type: 'error', error: error?.message || 'Unknown error' });
      }
    } finally {
      if (this._abortController === abortController) this._abortController = null;
      // Self-healing: whatever happened, keep polling until told to stop.
      if (isCurrent()) {
        this._schedule(run, delayMs ?? this._rateLimiter.getDelay(this._pollFrequency));
      }
    }
  }

  /**
   * AIC's tail can send again what earlier polls already returned: the entry
   * that ended the last page, or, after an empty page, several entries. Drop
   * whatever an earlier poll delivered so no event is shown or counted twice.
   * Identical entries inside one page are kept; those are separate lines.
   */
  _newEntries(rawEntries) {
    const keyed = (Array.isArray(rawEntries) ? rawEntries : []).map((raw) => ({ raw, key: entryKey(raw) }));
    const fresh = keyed.filter(({ key }) => !this._delivered.has(key));
    for (const { key } of keyed) {
      this._delivered.delete(key); // re-inserting makes it the most recent
      this._delivered.add(key);
    }
    while (this._delivered.size > MAX_DELIVERED_KEYS) this._delivered.delete(this._delivered.values().next().value);
    return fresh.map(({ raw }) => raw);
  }

  /**
   * Display rows with risks and actor. Every entry feeds the signal detector,
   * including noise, so that patterns across entries are seen whole; a noisy
   * entry is then hidden unless it carries a risk.
   */
  _rows(rawEntries) {
    const entries = rawEntries
      .map((raw) => ({ raw, normalized: normalizeLogEntry(raw) }))
      .filter((entry) => entry.normalized);
    this._signals.observe(entries.map((entry) => entry.normalized));

    const rows = [];
    for (const { raw, normalized } of entries) {
      const row = this._signals.annotate(normalized);
      if (row.risks.length === 0 && this._isNoise(raw)) continue;
      rows.push(row);
    }
    return rows;
  }

  _send(data) {
    if (this.ws.readyState !== OPEN) return false;
    try {
      this.ws.send(JSON.stringify(data));
      return true;
    } catch {
      return false;
    }
  }
}

module.exports = TailManager;
