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

function summarize(events) {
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
    principals: unique(events.map((event) => principalOf(event.payload))),
    clientAddresses: unique(events.map((event) => event.payload.client?.ip)),
    trackingIds: unique(events.flatMap((event) => event.trackingIds)),
    request,
    journeys,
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
  const seen = new Set();
  const rows = [];
  for (const raw of rawEntries) {
    const row = normalizeLogEntry(raw);
    if (!row) continue;
    const key = JSON.stringify(raw);
    if (seen.has(key)) continue;
    seen.add(key);
    rows.push(row);
  }

  // Oldest first. Entries without a usable timestamp keep their place at the end.
  rows.sort((a, b) => (time(a) ?? Infinity) - (time(b) ?? Infinity));

  const detector = createSignalDetector(signals);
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

  return { traceId: traceIdOf(transactionId), events, summary: summarize(events) };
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

  return { ...buildTrace(transactionId, entries, { signals }), truncated: Boolean(cookie) };
}

module.exports = { traceTransaction, buildTrace };
