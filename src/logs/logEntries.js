/**
 * Everything Sentinel knows about the shape of an AIC log entry lives here:
 * turning a raw entry into a display row, and deciding whether it is noise.
 * Both the live tail and the history search go through this module.
 */
const shippedCategories = require('../data/categories.json').noiseCategories || [];

const MAX_MESSAGE_LENGTH = 500;
const MAX_PREVIEW_LENGTH = 120;

/**
 * AIC gives every event of one external request the same transaction ID plus
 * an incrementing "/N" index (abc/0, abc/4, abc/0/4). The trace ID is the part
 * they share, which is what you search on to follow the whole request.
 */
function traceIdOf(transactionId) {
  if (typeof transactionId !== 'string') return '';
  return transactionId.trim().replace(/(\/\d+)+$/, '');
}

/** LDAP DN -> username (id=jane.doe,ou=user,... -> jane.doe). */
function cleanPrincipal(dn) {
  const match = String(dn).match(/^(?:id|uid)=([^,]+),/);
  return match ? match[1] : dn;
}

/** Who an event is about or was performed by, as a bare username; '' when unknown. */
function principalOf(payload) {
  const principal = payload?.principal || payload?.userId || payload?.runAs;
  const who = Array.isArray(principal) ? principal[0] : principal;
  return who ? String(cleanPrincipal(who)).trim() : '';
}

function journeyNode(info) {
  const parts = [];
  if (info.treeName) parts.push(info.treeName);
  if (info.displayName) parts.push(info.displayName);
  else if (info.nodeType) parts.push(info.nodeType);
  if (info.nodeOutcome) parts.push('-> ' + info.nodeOutcome);
  if (info.authLevel && info.authLevel !== '0') parts.push('level=' + info.authLevel);
  return parts.join(' > ');
}

const SYNC_EVENTS = new Set(['recon', 'sync']);

/**
 * An IDM reconciliation or sync event: what was compared, the situation found
 * and the action taken. A recon logs a start, one entry per object, and a
 * summary; the audit event itself only says "recon" and a status.
 */
function summarizeSync(payload) {
  const name = payload.eventName;
  const mapping = payload.mapping || '';
  const detail = payload.exception || '';

  if (payload.entryType === 'start') {
    const who = principalOf(payload);
    return [`${name} started`, mapping, who && `by ${who}`];
  }
  if (payload.entryType === 'summary') {
    const counts = [...String(payload.message || '').matchAll(/([A-Z_]+): (\d+)/g)]
      .filter(([, , count]) => Number(count) > 0)
      .map(([, situation, count]) => `${situation} ${count}`);
    const duration = payload.messageDetail?.duration;
    return [`${name} finished`, payload.status, counts.join(', '), mapping, Number.isFinite(duration) && `${duration}ms`, detail];
  }
  return [
    name,
    payload.status,
    [payload.situation, payload.action].filter(Boolean).join(' -> '),
    [payload.sourceObjectId, payload.targetObjectId].filter(Boolean).join(' => '),
    mapping,
    detail || (payload.status === 'FAILURE' ? payload.message : '')
  ];
}

// Java's logger puts the level at the start of a plain text line.
function levelOfText(text) {
  const match = /^(SEVERE|ERROR|WARNING|WARN|INFO|CONFIG|FINE|FINER|FINEST|DEBUG|TRACE):\s/.exec(String(text || ''));
  return match ? match[1] : '';
}

function summarize(payload) {
  if (SYNC_EVENTS.has(payload.eventName) && (payload.mapping || payload.situation)) {
    return summarizeSync(payload).filter(Boolean).map(String).join(' | ');
  }
  if (payload.message && !payload.entries && !payload.http) {
    return String(payload.message);
  }

  const parts = [];

  // Event name and result first, so failures are immediately visible.
  if (payload.eventName) parts.push(payload.eventName);
  if (payload.result) parts.push(payload.result);

  const who = principalOf(payload);
  if (who) parts.push(who);

  if (payload.component) parts.push(payload.component);
  if (payload.realm && payload.realm !== '/') parts.push(payload.realm);

  // Authentication entries (journey nodes, tree info)
  const info = Array.isArray(payload.entries) ? payload.entries[0]?.info : null;
  if (info) {
    const node = journeyNode(info);
    if (node) parts.push(node);
  }

  // HTTP access logs
  if (payload.http?.request) {
    const request = payload.http.request;
    parts.push((request.method || '') + ' ' + (request.path || ''));
    const response = payload.response || {};
    const status = response.statusCode || response.status;
    if (status) {
      const elapsed = Number.isFinite(response.elapsedTime) ? ` (${response.elapsedTime}ms)` : '';
      parts.push('-> ' + status + elapsed);
    }
    if (response.detail?.reason) parts.push(String(response.detail.reason));
  }

  // IDM activity/sync
  if (payload.operation) parts.push(payload.operation);
  if (payload.objectId) parts.push(payload.objectId);
  if (payload.status && typeof payload.status === 'string') parts.push(payload.status);
  if (payload.passwordChanged) parts.push('passwordChanged');
  if (Array.isArray(payload.changedFields) && payload.changedFields.length > 0) {
    const shown = payload.changedFields.slice(0, 5).join(', ');
    parts.push('[' + shown + (payload.changedFields.length > 5 ? ', ...' : '') + ']');
  }

  if (parts.length > 0) return parts.join(' | ');
  if (payload.message) return String(payload.message);

  const json = JSON.stringify(payload);
  return json.length > MAX_PREVIEW_LENGTH ? json.slice(0, MAX_PREVIEW_LENGTH) + '...' : json;
}

/**
 * Raw AIC log entry -> display row, or null when the entry carries no payload.
 *
 * Row: { timestamp, source, type, level, logger, transactionId, traceId,
 *        trackingIds, message, payload }
 * - `transactionId` is the event's own ID; `traceId` is shared by every event
 *   of the same request (see traceIdOf).
 * - `trackingIds` alias the session / OAuth tokens involved. They are not
 *   transaction IDs and are never used as one.
 * - `payload` is always an object (plaintext is wrapped as { message }).
 */
function normalizeLogEntry(raw) {
  if (!raw || !raw.payload) return null;
  const payload = typeof raw.payload === 'string' ? { message: raw.payload } : raw.payload;

  const transactionId = typeof payload.transactionId === 'string' ? payload.transactionId : '';

  return {
    timestamp: raw.timestamp || payload.timestamp || '',
    source: raw.source || '',
    type: raw.type || '',
    level: String(payload.level || payload.severity || (typeof raw.payload === 'string' ? levelOfText(raw.payload) : '')).toUpperCase(),
    logger: payload.logger || payload.eventName || payload.component || payload.topic || raw.type || '',
    transactionId,
    traceId: traceIdOf(transactionId),
    trackingIds: Array.isArray(payload.trackingIds) ? payload.trackingIds.filter((id) => typeof id === 'string') : [],
    message: summarize(payload).slice(0, MAX_MESSAGE_LENGTH),
    payload
  };
}

/**
 * Build a predicate over raw entries from the enabled noise category IDs.
 * Unknown IDs are ignored; with nothing enabled, nothing is noise.
 */
function createNoiseFilter(enabledCategoryIds, categories = shippedCategories) {
  const loggers = new Set();
  const prefixes = [];
  const enabled = new Set(Array.isArray(enabledCategoryIds) ? enabledCategoryIds : []);

  for (const category of categories) {
    if (!enabled.has(category.id)) continue;
    for (const logger of category.loggers || []) loggers.add(logger);
    prefixes.push(...(category.prefixes || []));
  }

  const userAgents = [];
  for (const category of categories) {
    if (enabled.has(category.id)) userAgents.push(...(category.logRequestUserAgents || []).map((agent) => agent.toLowerCase()));
  }

  if (loggers.size === 0 && prefixes.length === 0 && userAgents.length === 0) return () => false;

  return (raw) => {
    if (raw?.type === 'text/plain' && loggers.has('text/plain')) return true;
    if (userAgents.length > 0 && isLogRequestBy(raw?.payload, userAgents)) return true;
    const logger = raw?.payload?.logger;
    if (typeof logger !== 'string') return false;
    return loggers.has(logger) || prefixes.some((prefix) => logger.startsWith(prefix));
  };
}

// A request to the tenant's log API made by one of the named clients. The
// tenant audits those requests, so a log viewer sees itself reading logs.
function isLogRequestBy(payload, userAgents) {
  if (!payload || payload.eventName !== 'LOG-ACCESS-OUTCOME') return false;
  const header = payload.http?.request?.headers?.['user-agent'];
  const userAgent = String(Array.isArray(header) ? header[0] : header || '').toLowerCase();
  return userAgents.some((agent) => userAgent.startsWith(agent));
}

module.exports = { normalizeLogEntry, createNoiseFilter, traceIdOf, principalOf };
