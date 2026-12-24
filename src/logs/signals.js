/**
 * Security signals for log rows: risks worth a second look, and whether the
 * request came from an AI agent or other automation rather than a person.
 *
 * A detector is stateful: several risks only exist across rows (a burst of
 * failed logins, one address trying many users), and an actor identified on
 * one event of a request applies to every other event of that request. Feed
 * it rows in the order they happened, one detector per stream of rows.
 *
 * Signals are heuristics over audit events. They point at things to look at;
 * they are not verdicts.
 */
const shippedCatalog = require('../data/agents.json');
const { principalOf } = require('./logEntries');

const SEVERITY_ORDER = { high: 0, medium: 1, low: 2 };
const MAX_TRACKED_KEYS = 5000;
const MAX_EVENTS_PER_KEY = 500; // far above any threshold; keeps a flood from one key cheap

const DEFAULT_THRESHOLDS = {
  failedLoginsPerUser: 5,
  failedLoginsPerAddress: 10,
  failedLoginWindowMs: 5 * 60 * 1000,
  usersPerAddress: 5,
  deniedRequestsPerAddress: 20,
  deniedRequestWindowMs: 60 * 1000
};

const READ_OPERATIONS = new Set(['READ', 'QUERY']);
const LOGIN_OUTCOME_EVENTS = new Set(['AM-LOGIN-COMPLETED', 'AM-TREE-LOGIN-COMPLETED']);
const ENVIRONMENT_EVENTS = {
  'ESV-ACCESS-OUTCOME': 'Secret or variable changed',
  'PROMO-ACCESS-OUTCOME': 'Promotion changed',
  'ENVIRONMENT-ACCESS-OUTCOME': 'Environment setting changed'
};
const READ_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/** Sort comparator: most severe risk first. */
function bySeverity(a, b) {
  return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
}

/** A Map that forgets its least recently written key once it holds `limit` keys. */
function boundedMap(limit = MAX_TRACKED_KEYS) {
  const map = new Map();
  return {
    get: (key) => map.get(key),
    set(key, value) {
      map.delete(key); // re-inserting moves the key to the newest position
      if (map.size >= limit) map.delete(map.keys().next().value);
      map.set(key, value);
    }
  };
}

/** Counts things per key inside a sliding time window. */
function slidingWindow(windowMs) {
  const events = boundedMap();
  return {
    /** Record `value` for `key` at `time`; returns the values still inside the window. */
    add(key, time, value) {
      const recent = (events.get(key) || []).filter((event) => Math.abs(time - event.time) <= windowMs);
      recent.push({ time, value });
      if (recent.length > MAX_EVENTS_PER_KEY) recent.shift();
      events.set(key, recent);
      return recent.map((event) => event.value);
    },
    clear(key) {
      events.set(key, []);
    },
    values(key, time) {
      return (events.get(key) || [])
        .filter((event) => Math.abs(time - event.time) <= windowMs)
        .map((event) => event.value);
    }
  };
}

function headerValue(headers, name) {
  if (!headers || typeof headers !== 'object') return '';
  const key = Object.keys(headers).find((candidate) => candidate.toLowerCase() === name);
  const value = key ? headers[key] : '';
  return String(Array.isArray(value) ? value[0] || '' : value || '');
}

function minutes(ms) {
  return Math.round(ms / 60000);
}

function createSignalDetector({ agentClientIds = [], catalog = shippedCatalog, thresholds = {} } = {}) {
  const limits = { ...DEFAULT_THRESHOLDS, ...thresholds };
  const declaredAgents = new Set(agentClientIds.map((id) => String(id).trim().toLowerCase()).filter(Boolean));
  const suspectClientId = catalog.suspectClientIdPattern ? new RegExp(catalog.suspectClientIdPattern, 'i') : null;
  const agentTokens = (catalog.aiAgents || []).map((entry) => ({ ...entry, token: entry.userAgent.toLowerCase() }));
  const automationTokens = (catalog.automation || []).map((entry) => ({ ...entry, token: entry.userAgent.toLowerCase() }));

  const addressByTrace = boundedMap();
  const actorByTrace = boundedMap();
  const failedLogins = slidingWindow(limits.failedLoginWindowMs);
  const failedUsersByAddress = slidingWindow(limits.failedLoginWindowMs);
  const failedByAddress = slidingWindow(limits.failedLoginWindowMs);
  let eventCounter = 0;
  const deniedByAddress = slidingWindow(limits.deniedRequestWindowMs);
  let lastTime = 0;

  function identifyActor(payload) {
    const clientId = payload.request?.detail?.client_id;
    if (typeof clientId === 'string' && declaredAgents.has(clientId.toLowerCase())) {
      return { kind: 'ai-agent', name: clientId, confidence: 'declared', evidence: `OAuth client ${clientId} is listed as an AI agent` };
    }

    const userAgent = headerValue(payload.http?.request?.headers, 'user-agent');
    const lowered = userAgent.toLowerCase();
    if (lowered) {
      const agent = agentTokens.find((entry) => lowered.includes(entry.token));
      if (agent) return { kind: 'ai-agent', name: agent.name, confidence: 'identified', evidence: `User-Agent: ${userAgent}` };
    }

    if (typeof clientId === 'string' && suspectClientId?.test(clientId)) {
      return { kind: 'ai-agent', name: clientId, confidence: 'suspected', evidence: `OAuth client name ${clientId} suggests an AI agent` };
    }

    if (lowered) {
      const tool = automationTokens.find((entry) => lowered.includes(entry.token));
      if (tool) return { kind: 'automation', name: tool.name, confidence: 'identified', evidence: `User-Agent: ${userAgent}` };
    }

    if (payload.request?.detail?.grant_type === 'client_credentials' && typeof clientId === 'string') {
      return { kind: 'automation', name: clientId, confidence: 'identified', evidence: `OAuth client credentials grant by ${clientId}` };
    }
    return null;
  }

  function actorFor(row, payload) {
    const identified = identifyActor(payload);
    if (identified) {
      if (row.traceId) actorByTrace.set(row.traceId, identified);
      return identified;
    }
    const inherited = row.traceId ? actorByTrace.get(row.traceId) : null;
    return inherited ? { ...inherited, inherited: true } : null;
  }

  function risksFor(row, payload, time, actor) {
    const risks = [];
    const flag = (id, severity, reason) => risks.push({ id, severity, reason });

    const eventName = payload.eventName || '';
    const who = principalOf(payload);
    const realm = payload.realm || '';
    const address = payload.client?.ip || (row.traceId ? addressByTrace.get(row.traceId) : '') || '';
    const method = String(payload.http?.request?.method || '').toUpperCase();
    const result = String(payload.result || '').toUpperCase();
    let privilegedAction = false;
    // One login attempt can be logged as more than one outcome event; count it once.
    const attempt = row.traceId || `event-${++eventCounter}`;
    const distinct = (values) => new Set(values).size;

    if (LOGIN_OUTCOME_EVENTS.has(eventName) && result === 'FAILED') {
      flag('failed-login', 'low', `Failed login${who ? ` for ${who}` : ''}${address ? ` from ${address}` : ''}`);

      const window = minutes(limits.failedLoginWindowMs);
      const forUser = who ? distinct(failedLogins.add(`${realm}|${who}`, time, attempt)) : 0;
      const fromAddress = address ? distinct(failedByAddress.add(address, time, attempt)) : 0;
      if (forUser >= limits.failedLoginsPerUser) {
        flag('brute-force', 'high', `${forUser} failed logins for ${who} within ${window} min`);
      } else if (fromAddress >= limits.failedLoginsPerAddress) {
        flag('brute-force', 'high', `${fromAddress} failed logins from ${address} within ${window} min`);
      }
      if (who && address) {
        const users = distinct(failedUsersByAddress.add(address, time, who));
        if (users >= limits.usersPerAddress) {
          flag('password-spray', 'high', `Failed logins for ${users} different users from ${address} within ${window} min`);
        }
      }
    }

    if (LOGIN_OUTCOME_EVENTS.has(eventName) && (result === 'SUCCESSFUL' || result === 'SUCCESS')) {
      const earlierFailures = who ? distinct(failedLogins.values(`${realm}|${who}`, time)) : 0;
      if (earlierFailures >= limits.failedLoginsPerUser) {
        flag('login-after-failures', 'high', `Successful login for ${who} after ${earlierFailures} failed attempts`);
        failedLogins.clear(`${realm}|${who}`); // one flag per run of failures
      }
      if (realm === '/') {
        flag('admin-login', 'medium', `Login in the root realm, where tenant administrators sign in${who ? `: ${who}` : ''}`);
        privilegedAction = true;
      }
    }

    const isConfigEvent = eventName === 'AM-CONFIG-CHANGE' || eventName === 'CONFIG' || payload.topic === 'config';
    if (isConfigEvent && !READ_OPERATIONS.has(String(payload.operation || '').toUpperCase())) {
      const actorName = principalOf({ userId: payload.runAs || payload.userId });
      flag('config-change', 'medium',
        `Configuration ${String(payload.operation || 'change').toLowerCase()}${payload.objectId ? `: ${payload.objectId}` : ''}${actorName ? ` by ${actorName}` : ''}`);
      privilegedAction = true;
    }

    if (ENVIRONMENT_EVENTS[eventName] && method && !READ_METHODS.has(method)) {
      flag('environment-change', 'high',
        `${ENVIRONMENT_EVENTS[eventName]}: ${method} ${payload.http.request.path || ''}${who ? ` by ${who}` : ''}`.trim());
      privilegedAction = true;
    }

    if (eventName === 'AM-SELFSERVICE-PASSWORDCHANGE-COMPLETED' || payload.passwordChanged === true) {
      flag('credential-change', 'medium', `Password changed${payload.objectId ? ` for ${payload.objectId}` : who ? ` for ${who}` : ''}`);
    }

    const statusCode = Number(payload.response?.statusCode);
    if (payload.client?.ip && (statusCode === 401 || statusCode === 403)) {
      const denied = deniedByAddress.add(payload.client.ip, time, true).length;
      if (denied >= limits.deniedRequestsPerAddress) {
        flag('access-denied-burst', 'medium',
          `${denied} denied requests (401/403) from ${payload.client.ip} within ${Math.round(limits.deniedRequestWindowMs / 1000)}s`);
      }
    }

    if (privilegedAction && actor?.kind === 'ai-agent') {
      flag('agent-privileged-action', 'high', `Privileged action performed by an AI agent (${actor.name})`);
    }

    return risks.sort(bySeverity);
  }

  return {
    /**
     * Returns the row with two fields added:
     *   risks: [{ id, severity: 'high'|'medium'|'low', reason }], most severe first
     *   actor: null | { kind: 'ai-agent'|'automation', name,
     *                   confidence: 'declared'|'identified'|'suspected', evidence, inherited? }
     * `inherited` marks an actor identified on another event of the same request.
     */
    annotate(row) {
      const payload = row.payload && typeof row.payload === 'object' ? row.payload : {};
      const parsed = Date.parse(row.timestamp);
      const time = Number.isNaN(parsed) ? lastTime : parsed;
      lastTime = time;

      if (row.traceId && payload.client?.ip) addressByTrace.set(row.traceId, payload.client.ip);

      const actor = actorFor(row, payload);
      return { ...row, risks: risksFor(row, payload, time, actor), actor };
    }
  };
}

module.exports = { createSignalDetector, bySeverity };
