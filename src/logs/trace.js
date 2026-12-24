/**
 * One request, start to finish: every log entry that shares a transaction ID,
 * across AM and IDM, in the order it happened, with a summary of who did what
 * and how it ended.
 */
const { normalizeLogEntry, traceIdOf, principalOf } = require('./logEntries');
const { createSignalDetector, bySeverity } = require('./signals');

const DEFAULT_SOURCES = 'am-everything,idm-everything,environment-access';
const DEFAULT_MAX_PAGES = 3; // 1000 entries a page; each page is one call against the tenant's 60/min rate limit
const PROBLEM_LEVELS = new Set(['ERROR', 'SEVERE', 'WARN', 'WARNING']);

function unique(values) {
  return [...new Set(values.filter(Boolean))];
}

function time(row) {
  const parsed = Date.parse(row.timestamp);
  return Number.isNaN(parsed) ? null : parsed;
}

function summarize(events, isPlatformService = () => false) {
  const times = events.map(time).filter((value) => value !== null);
  const startedAt = times.length ? Math.min(...times) : null;
  const endedAt = times.length ? Math.max(...times) : null;

  const sourceCounts = new Map();
  for (const event of events) sourceCounts.set(event.source, (sourceCounts.get(event.source) || 0) + 1);

  const journeys = events
    .filter((event) => event.payload.eventName === 'AM-TREE-LOGIN-COMPLETED')
    .map((event) => ({
      tree: event.payload.entries?.[0]?.info?.treeName || '',
      outcome: String(event.payload.result || ''),
      principal: principalOf(event.payload)
    }));

  // The request as the tenant saw it arrive, and how it answered. A request
  // can make calls of its own (AM calling IDM), so the answer is the last
  // response to that same method and path, not just the last response.
  const attempt = events.find((event) => event.payload.http?.request);
  const sameCall = (event) => event.payload.http?.request?.method === attempt.payload.http.request.method &&
    event.payload.http?.request?.path === attempt.payload.http.request.path;
  const outcome = attempt && [...events].reverse().find((event) =>
    sameCall(event) && (event.payload.response?.statusCode || event.payload.response?.status));
  const request = attempt ? {
    method: attempt.payload.http.request.method || '',
    path: attempt.payload.http.request.path || '',
    status: outcome ? String(outcome.payload.response.statusCode || outcome.payload.response.status) : '',
    elapsedMs: Number.isFinite(outcome?.payload.response.elapsedTime) ? outcome.payload.response.elapsedTime : null
  } : null;

  const risks = new Map();
  for (const event of events) {
    for (const risk of event.risks) {
      if (!risks.has(risk.id)) risks.set(risk.id, risk);
    }
  }

  return {
    startedAt: startedAt === null ? null : new Date(startedAt).toISOString(),
    endedAt: endedAt === null ? null : new Date(endedAt).toISOString(),
    durationMs: startedAt === null ? 0 : endedAt - startedAt,
    eventCount: events.length,
    sources: [...sourceCounts].map(([source, count]) => ({ source, count })),
    // Who the request was for, not the platform services that handled it.
    principals: unique(events.map((event) => principalOf(event.payload)).filter((who) => !isPlatformService(who))),
    clientAddresses: unique(events.map((event) => event.payload.client?.ip)),
    trackingIds: unique(events.flatMap((event) => event.trackingIds)),
    request,
    journeys,
    // The tracking ID of the authentication session, which every request of
    // the journey shares. Null when the request ran no journey.
    journeyTrackingId: events.find((event) => JOURNEY_EVENTS.has(event.payload.eventName) && event.trackingIds.length > 0)?.trackingIds[0] || null,
    // Whether the request belongs to something larger that has its own view.
    reconId: events.find((event) => event.payload.reconId)?.payload.reconId || null,
    isCiba: events.some((event) => /\/bc-authorize$/.test(event.payload.http?.request?.path || '') ||
      event.payload.request?.detail?.grant_type === 'urn:openid:params:grant-type:ciba'),
    problems: events.filter((event) => PROBLEM_LEVELS.has(String(event.level).toUpperCase())).length,
    risks: [...risks.values()].sort(bySeverity),
    actor: events.find((event) => event.actor && !event.actor.inherited)?.actor || null
  };
}

/**
 * Assemble a trace from raw log entries (any order, duplicates allowed).
 *
 * Returns { traceId, events, summary }. Each event is a display row with
 * `risks`, `actor`, `offsetMs` (time since the first event of the request)
 * and `stepMs` (time since the event before it).
 */
function buildTrace(transactionId, rawEntries, { signals } = {}) {
  const wanted = traceIdOf(transactionId);
  const { events, detector } = timeline(rawEntries, { signals, belongs: (row, raw) => belongsToRequest(row, raw, wanted) });
  return { traceId: wanted, events, summary: summarize(events, detector.isPlatformService) };
}

// The tenant is asked for IDs that contain the request's ID, so "…-request-2"
// also brings back "…-request-20". Keep only this request: its own events,
// and entries the tenant split into plain text that name it.
function belongsToRequest(row, raw, wanted) {
  if (row.transactionId) return row.traceId === wanted;
  const text = typeof raw.payload === 'string' ? raw.payload : JSON.stringify(raw.payload ?? '');
  for (let at = text.indexOf(wanted); at !== -1; at = text.indexOf(wanted, at + 1)) {
    const next = text[at + wanted.length];
    if (next === undefined || !/[A-Za-z0-9-]/.test(next)) return true;
  }
  return false;
}

/** Rows oldest first, annotated, each with its time since the first and since the one before. */
function timeline(rawEntries, { signals, belongs = () => true } = {}) {
  const seen = new Set();
  const rows = [];
  for (const raw of rawEntries) {
    const row = normalizeLogEntry(raw);
    if (!row || !belongs(row, raw)) continue;
    const key = JSON.stringify(raw);
    if (seen.has(key)) continue;
    seen.add(key);
    rows.push(row);
  }

  // Oldest first. Entries without a usable timestamp keep their place at the end.
  rows.sort((a, b) => (time(a) ?? Infinity) - (time(b) ?? Infinity));

  const detector = createSignalDetector(signals);
  detector.observe(rows);
  const annotated = rows.map((row) => detector.annotate(row));
  const first = annotated.map(time).find((value) => value !== null) ?? null;
  let previous = first;
  const events = annotated.map((row) => {
    const at = time(row);
    const event = {
      ...row,
      offsetMs: first === null || at === null ? null : at - first,
      stepMs: previous === null || at === null ? null : at - previous
    };
    if (at !== null) previous = at;
    return event;
  });

  return { events, detector };
}

const JOURNEY_EVENTS = new Set(['AM-NODE-LOGIN-COMPLETED', 'AM-TREE-LOGIN-COMPLETED']);

/**
 * The nodes a journey went through, in order, and how each ended:
 * [{ at, offsetMs, tree, node, nodeType, outcome, requestId, final }].
 * `final` marks the journey's own result rather than a node's.
 */
function journeySteps(events) {
  return events
    .filter((event) => JOURNEY_EVENTS.has(event.payload.eventName))
    .map((event) => {
      const info = event.payload.entries?.[0]?.info || {};
      const final = event.payload.eventName === 'AM-TREE-LOGIN-COMPLETED';
      return {
        at: event.timestamp,
        offsetMs: event.offsetMs,
        tree: info.treeName || '',
        node: final ? '' : (info.displayName || info.nodeType || ''),
        nodeType: final ? '' : (info.nodeType || ''),
        outcome: String(final ? (event.payload.result || '') : (info.nodeOutcome ?? '')),
        requestId: event.traceId,
        final
      };
    });
}

/**
 * A whole journey: a login is several requests (one per screen), tied
 * together by the tracking ID of its authentication session.
 *
 * Returns { journeyId, events, steps, requests, summary }. Events are display
 * rows as in a trace, each with `requestIndex`; `requests` lists each request
 * with when it started, how long it took, and how long the person took before it.
 */
function buildJourney(journeyId, rawEntries, { signals } = {}) {
  const { events, detector } = timeline(rawEntries, { signals });

  const byRequest = new Map();
  for (const event of events) {
    const id = event.traceId || '';
    if (!byRequest.has(id)) byRequest.set(id, []);
    byRequest.get(id).push(event);
  }
  let previousEnd = null;
  const requests = [...byRequest].filter(([id]) => id).map(([id, own], index) => {
    const times = own.map(time).filter((value) => value !== null);
    const startedAt = times.length ? Math.min(...times) : null;
    const endedAt = times.length ? Math.max(...times) : null;
    const summary = summarize(own, detector.isPlatformService);
    const request = {
      index,
      traceId: id,
      startedAt: startedAt === null ? null : new Date(startedAt).toISOString(),
      durationMs: startedAt === null ? 0 : endedAt - startedAt,
      waitedMs: previousEnd === null || startedAt === null ? null : Math.max(startedAt - previousEnd, 0),
      eventCount: own.length,
      request: summary.request
    };
    if (endedAt !== null) previousEnd = endedAt;
    return request;
  });
  const indexOf = new Map(requests.map((request) => [request.traceId, request.index]));

  return {
    journeyId,
    events: events.map((event) => ({ ...event, requestIndex: indexOf.get(event.traceId) ?? null })),
    steps: journeySteps(events),
    requests,
    summary: summarize(events, detector.isPlatformService)
  };
}

/**
 * Fetch every stored entry of one request from the tenant and assemble it.
 *
 * `beginTime`/`endTime` bound the search (the tenant defaults to the last 24
 * hours). Resolves to { traceId, events, summary, truncated }; `truncated` is
 * true when the tenant had more pages than `maxPages` allowed. Rejects with
 * the client's LogApiError.
 */
async function traceTransaction(client, { transactionId, sources = DEFAULT_SOURCES, beginTime, endTime, maxPages = DEFAULT_MAX_PAGES, signals } = {}) {
  const entries = [];
  let cookie;
  let pages = 0;
  do {
    const { data } = await client.query({ source: sources, transactionId, beginTime, endTime, cookie });
    if (Array.isArray(data?.result)) entries.push(...data.result);
    cookie = data?.pagedResultsCookie || null;
    pages++;
  } while (cookie && pages < maxPages);

  const trace = buildTrace(transactionId, entries, { signals });
  return { ...trace, steps: journeySteps(trace.events), truncated: Boolean(cookie) };
}

const MAX_JOURNEY_REQUESTS = 12;

/**
 * Fetch a whole journey from the tenant by the tracking ID of its
 * authentication session: first the journey's own events, to learn which
 * requests it ran in, then everything those requests logged.
 *
 * Resolves to buildJourney's result plus `truncated`. Rejects with the
 * client's LogApiError.
 */
async function traceJourney(client, { trackingId, sources = DEFAULT_SOURCES, beginTime, endTime, maxPages = DEFAULT_MAX_PAGES, signals } = {}) {
  const found = await client.query({ source: 'am-authentication', trackingId, beginTime, endTime });
  const requestIds = unique((Array.isArray(found.data?.result) ? found.data.result : [])
    .filter((raw) => JOURNEY_EVENTS.has(raw?.payload?.eventName))
    .map((raw) => traceIdOf(raw.payload.transactionId)));
  if (requestIds.length === 0) return { ...buildJourney(trackingId, [], { signals }), truncated: false };

  const wanted = new Set(requestIds.slice(0, MAX_JOURNEY_REQUESTS));
  const entries = [];
  let cookie;
  let pages = 0;
  do {
    const { data } = await client.query({ source: sources, transactionIds: [...wanted], beginTime, endTime, cookie });
    if (Array.isArray(data?.result)) entries.push(...data.result);
    cookie = data?.pagedResultsCookie || null;
    pages++;
  } while (cookie && pages < maxPages);

  // "contains" matching can bring back neighbours (request-2 and request-20).
  const own = entries.filter((raw) => wanted.has(traceIdOf(raw?.payload?.transactionId)));
  return { ...buildJourney(trackingId, own, { signals }), truncated: Boolean(cookie) || requestIds.length > wanted.size };
}

/** Raw entries of any number of requests as { events, summary }. */
function buildTimeline(rawEntries, { signals } = {}) {
  const { events, detector } = timeline(rawEntries, { signals });
  return { events, summary: summarize(events, detector.isPlatformService) };
}

module.exports = { DEFAULT_SOURCES, buildTimeline, traceTransaction, traceJourney, buildTrace, buildJourney };
