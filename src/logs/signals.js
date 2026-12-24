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
const authentication = require('../data/authentication.json');
const { principalOf } = require('./logEntries');
const { findSecrets } = require('../../public/js/utils/secrets');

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

const { isUserId } = require('./identities');
const SERVICE_ACCOUNT_ROLE = 'internal/role/openidm-svcacct';
const PRIVATE_ADDRESS = /^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|::1$|f[cd])/i;
const MAX_USUAL_ADDRESSES = 3;

const verifyingNode = new RegExp(authentication.verifyingNodePattern, 'i');
const failedOutcome = new RegExp(authentication.failedOutcomePattern, 'i');
const registrationNode = new RegExp(authentication.registrationNodePattern, 'i');
const waitingNode = new RegExp(authentication.waitingNodePattern, 'i');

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

  const platform = catalog.platformServices || {};
  const platformClientId = platform.clientIdPattern ? new RegExp(platform.clientIdPattern, 'i') : null;
  const platformHosts = (platform.hosts || []).map((host) => String(host).toLowerCase());
  const addressByTrace = boundedMap();
  // A request makes calls of its own, numbered under it (id/0/0 calls
  // id/0/0/4/0). Actors are kept per call, so one applies to the calls made
  // on its behalf and never to the request above it.
  const actorByCall = boundedMap();
  const actorByTrace = boundedMap();
  const platformCalls = boundedMap();
  const failedLogins = slidingWindow(limits.failedLoginWindowMs);
  const failedUsersByAddress = slidingWindow(limits.failedLoginWindowMs);
  const failedByAddress = slidingWindow(limits.failedLoginWindowMs);
  const addressPatterns = boundedMap();
  const journeys = boundedMap();
  const serviceAccounts = boundedMap(); // ID to the public addresses it was used from
  let eventCounter = 0;
  const attemptsByTrace = boundedMap(); // failed logins of each kind in one request
  const deniedByAddress = slidingWindow(limits.deniedRequestWindowMs);
  let lastTime = 0;

  const depthOf = (transactionId) => String(transactionId || '').split('/').length;

  /** Is this one of the platform's own service clients? */
  function isPlatformService(name) {
    return Boolean(name) && Boolean(platformClientId) && platformClientId.test(String(name));
  }

  // The platform's plumbing: a call made by one of its own service clients,
  // or to its internal address.
  function isPlatformEvent(payload) {
    if (isPlatformService(principalOf(payload)) || isPlatformService(payload.request?.detail?.client_id)) return true;
    const path = String(payload.http?.request?.path || '').toLowerCase();
    return platformHosts.some((host) => path.startsWith(`https://${host}/`) || path.startsWith(`http://${host}/`) ||
      path.startsWith(`https://${host}:`) || path.startsWith(`http://${host}:`));
  }

  function notePlatformCall(row, payload) {
    if (row.transactionId && isPlatformEvent(payload)) platformCalls.set(row.transactionId, true);
  }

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
    const call = row.transactionId;
    let identified = identifyActor(payload);
    // Generic HTTP libraries are what the platform's own services use too.
    if (identified?.kind === 'automation' && call && platformCalls.get(call)) identified = null;
    if (identified) {
      if (call) {
        actorByCall.set(call, identified);
        const known = row.traceId ? actorByTrace.get(row.traceId) : null;
        if (row.traceId && (!known || depthOf(call) < known.depth)) {
          actorByTrace.set(row.traceId, { actor: identified, depth: depthOf(call) });
        }
      }
      return identified;
    }
    if (!call) return null;

    // The same call, then the calls it was made on behalf of.
    for (let id = call; id && id !== row.traceId; id = id.slice(0, Math.max(id.lastIndexOf('/'), 0))) {
      const known = actorByCall.get(id);
      if (known) return { ...known, inherited: true };
    }
    // Other events of the request at the same level or above (id/0, id/3).
    const known = row.traceId ? actorByTrace.get(row.traceId) : null;
    return known && known.depth <= depthOf(call) ? { ...known.actor, inherited: true } : null;
  }

  // A login through the Application module is an OAuth client or agent
  // authenticating as itself, not a person signing in.
  function isClientLogin(payload) {
    return Array.isArray(payload.entries) && payload.entries.some((entry) => entry?.moduleId === 'Application');
  }

  // A service account signs in through a journey of the platform's own, in the
  // root realm where no one else can add one, and is named by its ID alone.
  function isServiceAccountLogin(payload) {
    const who = principalOf(payload);
    return payload.entries?.[0]?.info?.treeName === authentication.serviceAccountJourney && isUserId(who) &&
      String(payload.userId || '').startsWith(`id=${who},`);
  }

  // The address of a service account's request, when it is not the first one
  // it was used from. An account used from many places has no usual one, so
  // yet another matters less, but is still told.
  function unusualServiceAddress(payload) {
    const who = principalOf(payload);
    const address = payload.client?.ip || payload.entries?.[0]?.info?.ipAddress;
    if (!isUserId(who)) return null;
    const known = serviceAccounts.get(who);
    if (!known && !(Array.isArray(payload.roles) && payload.roles.includes(SERVICE_ACCOUNT_ROLE))) return null;
    const addresses = known || new Set();
    if (!known) serviceAccounts.set(who, addresses);
    if (!address || PRIVATE_ADDRESS.test(address) || addresses.has(address)) return null;
    addresses.add(address);
    return addresses.size > 1 ? { address, severity: addresses.size <= MAX_USUAL_ADDRESSES ? 'medium' : 'low' } : null;
  }

  // Many people can share one address (an office, a VPN). Once a pattern has
  // been raised for it, later failures belong to that pattern but are not
  // each a new alarm: they stay low until the pattern has doubled in size or
  // stopped for a whole window.
  function addressSeverity(id, address, time, count) {
    const key = `${id}|${address}`;
    const known = addressPatterns.get(key);
    const ongoing = known && Math.abs(time - known.time) <= limits.failedLoginWindowMs && count < known.raisedAt * 2;
    addressPatterns.set(key, { time, raisedAt: ongoing ? known.raisedAt : count });
    return ongoing ? 'low' : 'high';
  }

  // What a journey has done so far, whichever of its requests it is on.
  function journeyOf(row) {
    const keys = [...(row.trackingIds || []), row.traceId].filter(Boolean);
    const journey = keys.map((key) => journeys.get(key)).find(Boolean) ||
      { nodes: 0, firstRequest: Infinity, verified: false, registered: false, waited: false };
    for (const key of keys) journeys.set(key, journey);
    return journey;
  }

  function noteJourneyNode(row, payload) {
    if (payload.eventName !== 'AM-NODE-LOGIN-COMPLETED') return;
    const info = payload.entries?.[0]?.info || {};
    const type = String(info.nodeType || '');
    const journey = journeyOf(row);
    journey.nodes++;
    const request = /-request-(\d+)$/.exec(row.traceId || '');
    journey.firstRequest = Math.min(journey.firstRequest, request ? Number(request[1]) : 1);
    if (verifyingNode.test(type) && !failedOutcome.test(String(info.nodeOutcome ?? ''))) journey.verified = true;
    if (registrationNode.test(type)) journey.registered = true;
    if (waitingNode.test(type)) journey.waited = true;
  }

  // One attempt can be logged as two kinds of outcome event, which count once.
  // The same kind again is another attempt: a caller can choose the ID of a
  // request, so many attempts may share one.
  function attemptOf(row, eventName) {
    if (!row.traceId) return `event-${++eventCounter}`;
    const key = `${row.traceId}|${eventName}`;
    const count = (attemptsByTrace.get(key) || 0) + 1;
    attemptsByTrace.set(key, count);
    return `${row.traceId}|${count}`;
  }

  function risksFor(row, payload, time, actor) {
    const risks = [];
    // `subject` is who or what the risk is about; rows that share a risk and
    // a subject are one incident.
    const flag = (id, severity, reason, subject = '') => risks.push({ id, severity, reason, subject: String(subject || '') });

    const eventName = payload.eventName || '';
    const who = principalOf(payload);
    const realm = payload.realm || '';
    const address = payload.client?.ip || payload.entries?.[0]?.info?.ipAddress ||
      (row.traceId ? addressByTrace.get(row.traceId) : '') || '';
    const method = String(payload.http?.request?.method || '').toUpperCase();
    const result = String(payload.result || '').toUpperCase();
    let privilegedAction = false;
    const distinct = (values) => new Set(values).size;

    if (LOGIN_OUTCOME_EVENTS.has(eventName) && result === 'FAILED') {
      flag('failed-login', 'low', `Failed login${who ? ` for ${who}` : ''}${address ? ` from ${address}` : ''}`, who || address);

      const window = minutes(limits.failedLoginWindowMs);
      const attempt = attemptOf(row, eventName);
      const forUser = who ? distinct(failedLogins.add(`${realm}|${who}`, time, attempt)) : 0;
      const fromAddress = address ? distinct(failedByAddress.add(address, time, attempt)) : 0;
      if (forUser >= limits.failedLoginsPerUser) {
        flag('brute-force', 'high', `${forUser} failed logins for ${who} within ${window} min`, who);
      } else if (fromAddress >= limits.failedLoginsPerAddress) {
        flag('brute-force', addressSeverity('brute-force', address, time, fromAddress), `${fromAddress} failed logins from ${address} within ${window} min`, address);
      }
      if (who && address) {
        const users = distinct(failedUsersByAddress.add(address, time, who));
        if (users >= limits.usersPerAddress) {
          flag('password-spray', addressSeverity('password-spray', address, time, users), `Failed logins for ${users} different users from ${address} within ${window} min`, address);
        }
      }
    }

    if (LOGIN_OUTCOME_EVENTS.has(eventName) && (result === 'SUCCESSFUL' || result === 'SUCCESS')) {
      const earlierFailures = who ? distinct(failedLogins.values(`${realm}|${who}`, time)) : 0;
      if (earlierFailures >= limits.failedLoginsPerUser) {
        flag('login-after-failures', 'high', `Successful login for ${who} after ${earlierFailures} failed attempts`, who);
        failedLogins.clear(`${realm}|${who}`); // one flag per run of failures
      }
      // Only when the journey was seen from its first request: otherwise the
      // step that checked a credential may simply have come earlier. New
      // accounts have nothing to check yet. The root realm's journeys are the
      // platform's own and cannot be edited; its logins are flagged below.
      const journey = eventName === 'AM-TREE-LOGIN-COMPLETED' && realm !== '/' ? journeyOf(row) : null;
      if (journey && journey.nodes > 0 && journey.firstRequest === 1 && !journey.verified && !journey.registered) {
        const tree = payload.entries?.[0]?.info?.treeName || 'unknown';
        flag('no-authentication', journey.waited ? 'low' : 'medium',
          `Journey ${tree} succeeded${who ? ` for ${who}` : ''} without a step known to check a credential${journey.waited ? '; it waited for an approval elsewhere' : '. A script or custom node may have checked one itself'}`, tree);
      }
      if (realm === '/' && !isClientLogin(payload)) {
        if (isServiceAccountLogin(payload)) {
          if (!serviceAccounts.get(who)) serviceAccounts.set(who, new Set());
          flag('service-login', 'low', `Service account ${who} signed in`, who);
        } else {
          flag('admin-login', 'medium', `Login in the root realm, where tenant administrators sign in${who ? `: ${who}` : ''}`, who);
        }
        privilegedAction = true;
      }
    }

    const unusual = unusualServiceAddress(payload);
    if (unusual) flag('service-account-address', unusual.severity, `Service account ${who} was used from ${unusual.address}, after another address`, who);

    const isConfigEvent = eventName === 'AM-CONFIG-CHANGE' || eventName === 'CONFIG' || payload.topic === 'config';
    if (isConfigEvent && !READ_OPERATIONS.has(String(payload.operation || '').toUpperCase())) {
      const actorName = principalOf({ userId: payload.runAs || payload.userId });
      flag('config-change', 'medium',
        `Configuration ${String(payload.operation || 'change').toLowerCase()}${payload.objectId ? `: ${payload.objectId}` : ''}${actorName ? ` by ${actorName}` : ''}`, actorName);
      privilegedAction = true;
    }

    if (ENVIRONMENT_EVENTS[eventName] && method && !READ_METHODS.has(method)) {
      flag('environment-change', 'high',
        `${ENVIRONMENT_EVENTS[eventName]}: ${method} ${payload.http.request.path || ''}${who ? ` by ${who}` : ''}`.trim(), who);
      privilegedAction = true;
    }

    if (eventName === 'AM-SELFSERVICE-PASSWORDCHANGE-COMPLETED' ||
      (payload.passwordChanged === true && !/^(CREATE|DELETE)$/i.test(payload.operation || ''))) {
      flag('credential-change', 'medium', `Password changed${payload.objectId ? ` for ${payload.objectId}` : who ? ` for ${who}` : ''}`, payload.objectId || who);
    }

    const statusCode = Number(payload.response?.statusCode);
    if (payload.client?.ip && (statusCode === 401 || statusCode === 403)) {
      const denied = deniedByAddress.add(payload.client.ip, time, true).length;
      if (denied >= limits.deniedRequestsPerAddress) {
        flag('access-denied-burst', 'medium',
          `${denied} denied requests (401/403) from ${payload.client.ip} within ${Math.round(limits.deniedRequestWindowMs / 1000)}s`, payload.client.ip);
      }
    }

    // One flag per row, for the worst of what it gives away. Never the value.
    const secrets = findSecrets(payload).sort(bySeverity);
    if (secrets.length > 0) {
      const where = secrets.map((secret) => `${secret.label}${secret.path && secret.path !== 'message' ? ` (${secret.path})` : ''}`);
      flag('secret-in-log', secrets[0].severity, `This entry contains ${where.join(' and ')}`, row.source);
    }

    if (privilegedAction && actor?.kind === 'ai-agent') {
      flag('agent-privileged-action', 'high', `Privileged action performed by an AI agent (${actor.name})`, actor.name);
    }

    return risks.sort(bySeverity);
  }

  return {
    isPlatformService,

    /**
     * Look over a batch before annotating it. Who made a call is often only
     * logged on a later event of that call, so seeing the batch first lets
     * the platform's own calls be recognised from their first event.
     */
    observe(rows) {
      for (const row of rows) {
        if (row && row.payload && typeof row.payload === 'object') notePlatformCall(row, row.payload);
      }
    },

    /**
     * Returns the row with two fields added:
     *   risks: [{ id, severity: 'high'|'medium'|'low', reason, subject }], most severe first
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
      notePlatformCall(row, payload);
      noteJourneyNode(row, payload);

      const actor = actorFor(row, payload);
      return { ...row, risks: risksFor(row, payload, time, actor), actor };
    }
  };
}

module.exports = { createSignalDetector, bySeverity };
