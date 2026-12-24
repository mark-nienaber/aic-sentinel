#!/usr/bin/env node
/**
 * Live checks: the running app against a real tenant, through a saved
 * connection. It reads logs only. It never asks for, sees or sends the API
 * key, and prints counts and IDs rather than log content.
 *
 *   npm start                 (in another terminal, with a saved connection)
 *   npm run test:e2e
 *
 * SENTINEL_URL     where the app runs (default http://127.0.0.1:3333)
 * SENTINEL_TENANT  name, URL or ID of the saved connection, if there are several
 *
 * Uses about 15 of the tenant's 60 log requests a minute, for about a minute.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const WebSocket = require('ws');

const BASE = (process.env.SENTINEL_URL || `http://127.0.0.1:${process.env.PORT || 3333}`).replace(/\/$/, '');
// The tenant audits every log request, so with the environment source on the
// checks below always have some activity of their own to look at.
const SOURCES = ['am-everything', 'idm-everything', 'environment-access'];
const TAIL_MS = 60_000;
const minutesAgo = (n) => new Date(Date.now() - n * 60_000).toISOString();
const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function api(path, body, origin = BASE) {
  const response = await fetch(`${BASE}/api${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { 'content-type': 'application/json', origin },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  return { status: response.status, body: await response.json() };
}

let tenantId;
let rows = [];

/** Collect what the live tail sends for a while. */
function tail(durationMs) {
  return new Promise((resolve, reject) => {
    const socket = new WebSocket(`${BASE.replace(/^http/, 'ws')}/ws/tail`, { origin: BASE });
    const seen = { rows: [], polls: 0, errors: [] };
    socket.on('error', reject);
    socket.on('open', () => socket.send(JSON.stringify({ type: 'connect', tenantId })));
    socket.on('message', (raw) => {
      const message = JSON.parse(raw);
      if (message.type === 'connected') {
        socket.send(JSON.stringify({ type: 'start_tail', sources: SOURCES, pollFrequency: 8, enabledNoiseCategories: [] }));
        setTimeout(() => { socket.close(); resolve(seen); }, durationMs);
      } else if (message.type === 'logs') {
        seen.polls++;
        seen.rows.push(...message.logs);
      } else if (message.type === 'error') {
        seen.errors.push(message.error);
      }
    });
  });
}

test('live tenant', async (t) => {
  await t.test('a saved connection is available and exposes no credentials', async () => {
    const { status, body } = await api('/tenants');
    assert.equal(status, 200);
    const tenants = Array.isArray(body) ? body : body.tenants;
    const wanted = process.env.SENTINEL_TENANT;
    const matching = wanted ? tenants.filter((tenant) => [tenant.id, tenant.name, tenant.origin].includes(wanted)) : tenants;
    assert.equal(matching.length, 1, `expected one saved connection, found ${matching.length}; set SENTINEL_TENANT to choose`);
    assert.doesNotMatch(JSON.stringify(body), /"(apiKey|apiSecret|secret)"/i);
    tenantId = matching[0].id;
  });
  if (!tenantId) return;

  await t.test('another site cannot use the API', async () => {
    assert.equal((await api('/tenants', undefined, 'https://example.com')).status, 403);
  });

  await t.test('history search returns display rows, oldest first', async () => {
    const { body } = await api('/logs/search', { tenantId, source: SOURCES.join(','), beginTime: minutesAgo(120), endTime: minutesAgo(1) });
    assert.equal(body.error, undefined);
    rows = body.result;
    assert.ok(rows.length > 0, 'no logs in the last two hours; use the tenant and try again');
    for (const row of rows) assert.ok(row.timestamp && row.source && typeof row.message === 'string' && Array.isArray(row.risks));
    const times = rows.map((row) => Date.parse(row.timestamp));
    assert.ok(times.every((time, index) => index === 0 || time >= times[index - 1]), 'rows are in time order');
  });

  await t.test('a trace holds one request and every event the search saw of it', async (t) => {
    const counts = new Map();
    for (const row of rows) if (row.transactionId) counts.set(row.traceId, (counts.get(row.traceId) || 0) + 1);
    const [traceId, count] = [...counts].sort((a, b) => b[1] - a[1])[0] || [];
    if (!traceId) return t.skip('no traceable request in the last two hours');
    const { body } = await api('/logs/trace', { tenantId, transactionId: traceId, beginTime: minutesAgo(180), endTime: new Date().toISOString() });
    assert.equal(body.error, undefined);
    assert.ok(body.truncated || body.events.length >= count, `trace has ${body.events.length} events, the search saw ${count}`);
    assert.ok(body.events.every((event) => !event.transactionId || event.traceId === traceId));
  });

  await t.test('a journey is joined across its requests', async (t) => {
    const step = rows.find((row) => row.payload.eventName === 'AM-TREE-LOGIN-COMPLETED' && row.trackingIds.length > 0);
    if (!step) return t.skip('no journey finished in the last two hours');
    const at = Date.parse(step.timestamp);
    const { body } = await api('/logs/journey', {
      tenantId, trackingId: step.trackingIds[0], beginTime: new Date(at - 30 * 60_000).toISOString(), endTime: new Date(Math.min(at + 30 * 60_000, Date.now())).toISOString()
    });
    assert.equal(body.error, undefined);
    assert.ok(body.requests.some((request) => request.traceId === step.traceId));
    assert.ok(body.steps.some((entry) => entry.final));
  });

  await t.test('the live tail repeats nothing and misses nothing', async (t) => {
    const seen = await tail(TAIL_MS);
    assert.deepEqual(seen.errors, []);
    assert.ok(seen.polls >= 3, `only ${seen.polls} polls`);
    const idsOf = (list) => list.map((row) => row.payload._id).filter(Boolean);
    const ids = idsOf(seen.rows);
    assert.equal(new Set(ids).size, ids.length, 'an event was sent twice');
    if (ids.length < 4) return t.skip(`only ${ids.length} audit events while tailing; use the tenant during the run`);

    // Stored logs trail the tail, so compare once they have caught up, and
    // only the middle of the window, where the tail was certainly listening.
    await wait(20_000);
    const times = seen.rows.map((row) => Date.parse(row.timestamp)).sort((a, b) => a - b);
    const from = times[0] + 1000;
    const to = times[times.length - 1] - 8000;
    if (to - from < 5000) return t.skip('too little activity while tailing to compare');
    const { body } = await api('/logs/search', { tenantId, source: SOURCES.join(','), beginTime: new Date(from).toISOString(), endTime: new Date(to).toISOString() });
    assert.equal(body.error, undefined);
    const tailed = new Set(ids);
    const stored = idsOf(body.result);
    const missing = stored.filter((id) => !tailed.has(id));
    t.diagnostic(`${seen.polls} polls, ${ids.length} audit events tailed, ${stored.length} stored in the compared window, ${missing.length} missing`);
    assert.equal(missing.length, 0, `${missing.length} of ${stored.length} stored events never reached the tail`);
  });
});
