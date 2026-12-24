const https = require('https');
const { URL } = require('url');
const { traceIdOf } = require('../logs/logEntries');
const { userAgent } = require('./clientIdentity');

const MAX_RESPONSE_SIZE = 10 * 1024 * 1024; // 10 MB
const REQUEST_TIMEOUT_MS = 30000;
const DEFAULT_RETRY_AFTER_SECONDS = 60; // the documented rate-limit window
const MAX_QUERY_WINDOW_MS = 24 * 60 * 60 * 1000; // AIC: beginTime must be within 24h of endTime
// Long enough that a "contains" search is specific; nothing that could end the quoted filter string.
const TRACE_ID_PATTERN = /^[^"\\\u0000-\u001f]{8,200}$/;

/**
 * The one way a LogClient call fails.
 *
 * kind: aborted | timeout | too_large | network | invalid_response |
 *       rate_limited | unauthorized | forbidden | not_found | bad_request | unavailable
 *
 * `message` is always fit to show to the person using Sentinel.
 */
class LogApiError extends Error {
  constructor({ kind, message, statusCode = null, retryAfter = null, data = null, rateLimit = null, durationMs = null }) {
    super(message);
    this.name = 'LogApiError';
    this.kind = kind;
    this.statusCode = statusCode;
    this.retryAfter = retryAfter;
    this.data = data;
    this.rateLimit = rateLimit;
    this.durationMs = durationMs;
  }
}

function httpFailure(statusCode, data, retryAfter) {
  if (statusCode === 429) {
    return { kind: 'rate_limited', message: `Rate limited by tenant — retry in ${retryAfter}s` };
  }
  if (statusCode === 401) return { kind: 'unauthorized', message: 'Invalid API key or secret (401 Unauthorized)' };
  if (statusCode === 403) return { kind: 'forbidden', message: 'Access denied (403 Forbidden)' };
  if (statusCode === 404) {
    return { kind: 'not_found', message: 'Endpoint not found — check tenant URL (should be https://your-tenant.forgeblocks.com)' };
  }
  if (statusCode === 502) {
    return { kind: 'unavailable', message: 'Tenant returned 502 Bad Gateway — the tenant may be temporarily unavailable or the URL may be incorrect' };
  }
  if (statusCode === 503) {
    return { kind: 'unavailable', message: 'Tenant returned 503 Service Unavailable — try again in a few seconds' };
  }
  if (statusCode >= 500) {
    return { kind: 'unavailable', message: `Tenant returned ${statusCode} Server Error — the tenant may be temporarily unavailable` };
  }
  const detail = data === null ? '' : `: ${JSON.stringify(data)}`;
  return { kind: 'bad_request', message: `API error ${statusCode}${detail}` };
}

/** Seconds to wait after a 429: Retry-After if sent, else until X-RateLimit-Reset. */
function retryAfterSeconds(headers, rateLimit) {
  const explicit = parseInt(headers['retry-after'], 10);
  if (explicit > 0) return explicit;
  const untilReset = Math.ceil(rateLimit.reset - Date.now() / 1000);
  if (untilReset > 0 && untilReset <= DEFAULT_RETRY_AFTER_SECONDS) return untilReset;
  return DEFAULT_RETRY_AFTER_SECONDS;
}

/**
 * Filter matching every entry of a transaction. This is the form the AIC docs
 * recommend: the plain `transactionId` parameter misses large entries that
 * were split into plaintext, and an exact ID misses the request's other events.
 */
function transactionFilter(transactionId) {
  const traceId = traceIdOf(transactionId);
  if (!TRACE_ID_PATTERN.test(traceId)) {
    throw new LogApiError({
      kind: 'bad_request',
      message: 'Transaction ID must be 8 to 200 characters and must not contain quotes or backslashes'
    });
  }
  return `/payload/transactionId co "${traceId}" or /payload co "${traceId}"`;
}

function assertFilterId(id, what) {
  if (typeof id !== 'string' || !TRACE_ID_PATTERN.test(id)) {
    throw new LogApiError({
      kind: 'bad_request',
      message: `${what} must be 8 to 200 characters and must not contain quotes or backslashes`
    });
  }
}

/** A value from outside, quoted for a query filter. Throws when it could end the quotes. */
function quoted(value, what) {
  const text = String(value ?? '').trim();
  if (!text || text.length > 200 || /["\\\u0000-\u001f]/.test(text)) {
    throw new LogApiError({ kind: 'bad_request', message: `${what} must be 1 to 200 characters and must not contain quotes or backslashes` });
  }
  return `"${text}"`;
}

/** Filter matching every entry that carries a tracking ID (a session or token alias). */
function trackingFilter(trackingId) {
  assertFilterId(trackingId, 'Tracking ID');
  return `/payload/trackingIds eq "${trackingId}"`;
}

/** Filter matching every entry of one IDM reconciliation. */
function reconFilter(reconId) {
  assertFilterId(reconId, 'Recon ID');
  return `/payload/reconId eq "${reconId}"`;
}

/** Filter matching every entry of any of several requests. */
function anyTransactionFilter(transactionIds) {
  const ids = [...new Set(transactionIds.map(traceIdOf))];
  ids.forEach((id) => assertFilterId(id, 'Transaction ID'));
  return ids.map((id) => `/payload/transactionId co "${id}"`).join(' or ');
}

function assertQueryWindow(beginTime, endTime) {
  const end = endTime ? Date.parse(endTime) : Date.now();
  const begin = beginTime ? Date.parse(beginTime) : end;
  if (Number.isNaN(begin) || Number.isNaN(end)) {
    throw new LogApiError({ kind: 'bad_request', message: 'Begin and end times must be ISO 8601 timestamps' });
  }
  if (end < begin) {
    throw new LogApiError({ kind: 'bad_request', message: 'Begin time must be before end time' });
  }
  if (end - begin > MAX_QUERY_WINDOW_MS) {
    throw new LogApiError({
      kind: 'bad_request',
      message: 'Time range must be 24 hours or less — Advanced Identity Cloud does not search wider windows in one request'
    });
  }
}

class LogClient {
  constructor({ origin, apiKey, apiSecret, lookup, transport = https, timeoutMs = REQUEST_TIMEOUT_MS }) {
    if (!origin || typeof lookup !== 'function') {
      throw new Error('LogClient requires a prevalidated origin and pinned DNS lookup');
    }

    this.origin = origin.replace(/\/$/, '');
    this.apiKey = apiKey;
    this.apiSecret = apiSecret;
    this.lookup = lookup;
    this.transport = transport;
    this.timeoutMs = timeoutMs;

    // Reuse TCP+TLS connections across requests
    this._agent = new transport.Agent({ keepAlive: true, maxSockets: 2 });
  }

  _request(path, signal) {
    return new Promise((resolve, reject) => {
      const startTime = Date.now();
      let settled = false;
      let timeout = null;
      let req = null;
      let onAbort = null;

      const finish = (settle, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        if (onAbort) signal.removeEventListener('abort', onAbort);
        settle(value);
      };
      const fail = (details) => {
        finish(reject, new LogApiError({ durationMs: Date.now() - startTime, ...details }));
        req?.destroy();
      };

      if (signal?.aborted) {
        fail({ kind: 'aborted', message: 'Request aborted' });
        return;
      }

      const url = new URL(path, this.origin);
      req = this.transport.request({
        hostname: url.hostname,
        port: url.port || 443,
        path: url.pathname + url.search,
        method: 'GET',
        // The tenant audits log requests too; naming ourselves lets the viewer hide its own.
        headers: { 'x-api-key': this.apiKey, 'x-api-secret': this.apiSecret, 'user-agent': userAgent() },
        agent: this._agent,
        lookup: this.lookup
      }, (res) => {
        const rateLimit = {
          limit: parseInt(res.headers['x-ratelimit-limit'], 10) || 0,
          remaining: parseInt(res.headers['x-ratelimit-remaining'], 10) || 0,
          reset: parseInt(res.headers['x-ratelimit-reset'], 10) || 0
        };

        const chunks = [];
        let totalSize = 0;

        res.on('data', (chunk) => {
          totalSize += chunk.length;
          if (totalSize > MAX_RESPONSE_SIZE) {
            fail({ kind: 'too_large', message: 'Response too large (>10MB)', statusCode: res.statusCode });
            return;
          }
          chunks.push(chunk);
        });

        res.on('error', (e) => fail({ kind: 'network', message: e.message || 'Connection lost' }));

        res.on('end', () => {
          const statusCode = res.statusCode;
          let data = null;
          let isJson = true;
          try {
            data = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          } catch {
            isJson = false;
          }

          if (statusCode >= 400) {
            const retryAfter = statusCode === 429 ? retryAfterSeconds(res.headers, rateLimit) : null;
            fail({ ...httpFailure(statusCode, data, retryAfter), statusCode, retryAfter, data, rateLimit });
            return;
          }

          if (!isJson) {
            fail({
              kind: 'invalid_response',
              message: 'Unexpected response from tenant (not JSON) — check the tenant URL is correct',
              statusCode,
              rateLimit
            });
            return;
          }

          finish(resolve, { data, rateLimit, statusCode, durationMs: Date.now() - startTime });
        });
      });

      // Full lifecycle timeout (covers connect + response body)
      timeout = setTimeout(() => fail({ kind: 'timeout', message: 'Request timeout' }), this.timeoutMs);

      req.on('error', (e) => fail({ kind: 'network', message: e.message || 'Network error' }));

      if (signal) {
        onAbort = () => fail({ kind: 'aborted', message: 'Request aborted' });
        signal.addEventListener('abort', onAbort, { once: true });
      }

      req.end();
    });
  }

  /** Fetch the next page of live logs. Rejects with LogApiError. */
  async tail(source, cookie, signal) {
    let path = `/monitoring/logs/tail?source=${encodeURIComponent(source)}`;
    if (cookie) {
      path += `&_pagedResultsCookie=${encodeURIComponent(cookie)}`;
    }
    return this._request(path, signal);
  }

  /**
   * Search stored logs (AIC keeps 30 days; one request covers at most 24 hours).
   * `transactionId` finds every entry of that request across the given sources,
   * with or without its "/N" event index. Rejects with LogApiError.
   */
  async query({ source, beginTime, endTime, transactionId, transactionIds, trackingId, reconId, queryFilter, cookie }) {
    assertQueryWindow(beginTime, endTime);
    let filter = queryFilter || '';
    const narrow = (clause) => { filter = filter ? `(${filter}) and (${clause})` : clause; };
    if (transactionId) narrow(transactionFilter(transactionId));
    if (Array.isArray(transactionIds) && transactionIds.length > 0) narrow(anyTransactionFilter(transactionIds));
    if (trackingId) narrow(trackingFilter(trackingId));
    if (reconId) narrow(reconFilter(reconId));

    const params = new URLSearchParams();
    params.set('source', source);
    if (beginTime) params.set('beginTime', beginTime);
    if (endTime) params.set('endTime', endTime);
    if (filter) params.set('_queryFilter', filter);
    if (cookie) params.set('_pagedResultsCookie', cookie);
    return this._request(`/monitoring/logs?${params.toString()}`);
  }

  /** Resolves when the tenant accepts these credentials. Rejects with LogApiError. */
  async testConnection() {
    return this.tail('am-everything', null);
  }

  /** Release pooled connections. The client must not be used afterwards. */
  destroy() {
    if (this._agent) {
      this._agent.destroy();
      this._agent = null;
    }
  }
}

module.exports = LogClient;
module.exports.LogApiError = LogApiError;
module.exports.quoted = quoted;
