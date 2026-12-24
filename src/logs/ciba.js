/**
 * One CIBA request end to end: an agent asks for a customer to be
 * authenticated, polls for the token while the customer decides on their own
 * device, and is given a token or refused.
 *
 * The agent's request and all its polls share a tracking ID. The customer's
 * own journey does not, and nothing in the log links the two, so it is found
 * by the same person being active in the same few minutes and marked `likely`.
 */
const { buildTimeline, DEFAULT_SOURCES } = require('./trace');
const { traceIdOf, principalOf } = require('./logEntries');

const CUSTOMER_LEAD_MS = 60 * 1000;
const CUSTOMER_LAG_MS = 2 * 60 * 1000;
const MAX_REQUESTS = 12;
const WAITING = /^(waiting|pending|done)$/i;

const pathOf = (event) => String(event.payload.http?.request?.path || '');
const isRequest = (event) => /\/bc-authorize$/.test(pathOf(event));
const isPoll = (event) => /\/access_token$/.test(pathOf(event));
const infoOf = (event) => event.payload.entries?.[0]?.info || {};
const isNode = (event) => event.payload.eventName === 'AM-NODE-LOGIN-COMPLETED';
const isJourneyEnd = (event) => event.payload.eventName === 'AM-TREE-LOGIN-COMPLETED';
const statusOf = (event) => Number(event.payload.response?.statusCode) || null;

function nodeStep(event, lane) {
  const info = infoOf(event);
  const end = isJourneyEnd(event);
  const outcome = String(end ? event.payload.result || '' : info.nodeOutcome ?? '');
  return {
    at: event.timestamp, lane, title: end ? `Journey ${info.treeName || ''} finished` : info.displayName || info.nodeType || 'Node',
    detail: end ? '' : info.nodeType || '', outcome, requestId: event.traceId,
    tone: /^(failed|false|rejected|denied|expired)$/i.test(outcome) ? 'bad' : end ? 'good' : ''
  };
}

/**
 * Returns { trackingId, customer, client, journey, outcome, polls, waitedMs,
 * steps, events, summary }.
 * - `outcome`: 'issued' | 'refused' | 'waiting'
 * - `steps`: [{ at, offsetMs, lane: 'agent'|'tenant'|'customer', title, detail,
 *   outcome, tone, requestId, likely? }] with repeated polls folded into one.
 */
function buildCiba(trackingId, rawEntries, { customerEntries = [], signals } = {}) {
  const { events, summary } = buildTimeline(rawEntries, { signals });
  const byRequest = new Map();
  for (const event of events) {
    if (!event.traceId) continue;
    if (!byRequest.has(event.traceId)) byRequest.set(event.traceId, []);
    byRequest.get(event.traceId).push(event);
  }

  const steps = [];
  let customer = '';
  let client = '';
  let journey = '';
  let polls = 0;
  let waiting = null;
  let refusedAtRequest = false;
  let result = '';
  let issued = null;

  for (const own of byRequest.values()) {
    const access = own.filter((event) => isRequest(event) || isPoll(event));
    const answer = access.find((event) => event.payload.eventName === 'AM-ACCESS-OUTCOME');
    const nodes = own.filter((event) => isNode(event) || isJourneyEnd(event));
    const end = nodes.find(isJourneyEnd);
    for (const node of nodes) {
      customer = customer || principalOf(node.payload);
      journey = journey || infoOf(node).treeName || '';
    }
    if (answer) client = client || principalOf(answer.payload);
    client = client || access.map((event) => event.payload.request?.detail?.client_id).find(Boolean) || '';

    if (own.some(isRequest)) {
      const status = answer ? statusOf(answer) : null;
      refusedAtRequest = status !== null && status >= 400;
      steps.push({
        at: own[0].timestamp, lane: 'agent', title: 'Asked for the customer to be authenticated', detail: 'bc-authorize',
        outcome: status ? String(status) : '', tone: refusedAtRequest ? 'bad' : '', requestId: own[0].traceId
      });
      steps.push(...nodes.map((event) => nodeStep(event, 'tenant')));
      if (end) result = String(end.payload.result || '');
      continue;
    }

    polls++;
    const last = nodes.filter(isNode).pop();
    const state = String(last ? infoOf(last).nodeOutcome ?? '' : '');
    if (!end && (!last || WAITING.test(state))) {
      if (!waiting) {
        waiting = { at: own[0].timestamp, lane: 'agent', detail: 'access_token', outcome: 'waiting', tone: '', requestId: own[0].traceId, count: 0 };
        steps.push(waiting);
      }
      waiting.count++;
      waiting.until = own[own.length - 1].timestamp;
      continue;
    }

    waiting = null;
    steps.push({ at: own[0].timestamp, lane: 'agent', title: 'Asked for the token', detail: 'access_token', outcome: '', tone: '', requestId: own[0].traceId });
    steps.push(...nodes.map((event) => nodeStep(event, 'tenant')));
    if (end) result = String(end.payload.result || '');
    const status = answer ? statusOf(answer) : null;
    if (status) {
      issued = status < 400;
      steps.push({
        at: answer.timestamp, lane: 'tenant', title: issued ? 'Token issued to the agent' : 'Token refused', detail: 'access_token',
        outcome: String(status), tone: issued ? 'good' : 'bad', requestId: answer.traceId
      });
    }
  }
  for (const step of steps) {
    if (step.count) step.title = step.count === 1 ? 'Asked for the token, customer still deciding' : `Asked for the token ${step.count} times, customer still deciding`;
  }

  // Someone approving a request does so after it was made, in a journey of
  // its own: anything already under way, or another run of the agent's
  // journey, belongs to a different request.
  const started = Date.parse(events[0]?.timestamp);
  const others = buildTimeline(customerEntries, { signals }).events
    .filter((event) => (isNode(event) || isJourneyEnd(event)) && !event.trackingIds.includes(trackingId) && !byRequest.has(event.traceId));
  const sessionOf = (event) => event.trackingIds[0] || event.traceId;
  const unrelated = new Set(others
    .filter((event) => Date.parse(event.timestamp) < started || infoOf(event).treeName === journey).map(sessionOf));
  const customerEvents = others.filter((event) => !unrelated.has(sessionOf(event)));
  steps.push(...customerEvents.map((event) => ({ ...nodeStep(event, 'customer'), journey: infoOf(event).treeName || '', likely: true })));

  steps.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  for (const step of steps) step.offsetMs = Date.parse(step.at) - started;

  const succeeded = /^success/i.test(result);
  const outcome = issued === true || (issued === null && succeeded && polls > 0) ? 'issued'
    : refusedAtRequest || issued === false || /^fail/i.test(result) ? 'refused' : 'waiting';
  return {
    trackingId, customer, client, journey, outcome, polls,
    waitedMs: events.length ? Date.parse(events[events.length - 1].timestamp) - started : 0,
    steps, events, summary
  };
}

/** Fetch one CIBA request by the tracking ID its journey nodes carry. */
async function traceCiba(client, { trackingId, beginTime, endTime, signals } = {}) {
  const window = { beginTime, endTime };
  const found = [];
  let cookie;
  for (let page = 0; page < 2; page++) {
    const { data } = await client.query({ source: 'am-authentication', trackingId, cookie, ...window });
    found.push(...(Array.isArray(data?.result) ? data.result : []));
    cookie = data?.pagedResultsCookie;
    if (!cookie) break;
  }
  if (found.length === 0) return { ...buildCiba(trackingId, []), truncated: false };

  // The first requests and the last ones tell the story; the polls between
  // them are already known from their nodes.
  found.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
  const ids = [...new Set(found.map((raw) => traceIdOf(raw.payload?.transactionId)).filter(Boolean))];
  const wanted = new Set(ids.length <= MAX_REQUESTS ? ids : [...ids.slice(0, 4), ...ids.slice(-(MAX_REQUESTS - 4))]);
  const { data } = await client.query({ source: DEFAULT_SOURCES, transactionIds: [...wanted], ...window });
  const detail = (Array.isArray(data?.result) ? data.result : []).filter((raw) => wanted.has(traceIdOf(raw?.payload?.transactionId)));

  const principal = found.map((raw) => principalOf(raw.payload)).find(Boolean);
  let customerEntries = [];
  if (principal && !/["\\\u0000-\u001f]/.test(principal)) {
    const first = Date.parse(found[0].timestamp);
    const last = Date.parse(found[found.length - 1].timestamp);
    const answer = await client.query({
      source: 'am-authentication', queryFilter: `/payload/principal eq "${principal}"`,
      beginTime: new Date(first - CUSTOMER_LEAD_MS).toISOString(), endTime: new Date(Math.min(last + CUSTOMER_LAG_MS, Date.now())).toISOString()
    }).catch(() => null);
    customerEntries = answer?.data?.result || [];
  }
  return { ...buildCiba(trackingId, [...found, ...detail], { customerEntries, signals }), truncated: Boolean(data?.pagedResultsCookie || cookie) };
}

module.exports = { buildCiba, traceCiba };
