const test = require('node:test');
const assert = require('node:assert/strict');
const { buildRecon, traceRecon, listRecons } = require('../../src/logs/recon');

const R = 'recon-0001-0002';
const at = (ms) => new Date(Date.parse('2026-12-24T10:00:00.000Z') + ms).toISOString();
let id = 0;
const raw = (ms, payload, source = 'idm-recon') => ({
  timestamp: at(ms), source, type: 'application/json', payload: { _id: `e-${++id}`, transactionId: 'txn-12345678/0', ...payload }
});
const recon = (ms, payload) => raw(ms, { eventName: 'recon', reconId: R, mapping: 'csv_user', userId: 'admin-1', ...payload });
const object = (ms, status, situation, action, n, extra = {}) => recon(ms, {
  entryType: 'entry', status, situation, action, sourceObjectId: `system/csv/account/${n}`, targetObjectId: `managed/user/${n}`, ...extra
});
const start = recon(0, { entryType: 'start' });
const summary = recon(900, {
  entryType: 'summary', status: 'SUCCESS',
  messageDetail: {
    duration: 900, state: 'SUCCESS', started: at(0), ended: at(900), statusSummary: { SUCCESS: 3, FAILURE: 2 },
    situationSummary: { CONFIRMED: 2, ABSENT: 3, FOUND: 0 }, progress: { target: { created: 1, updated: 0, deleted: 0 }, links: { created: 1 } },
    durationSummary: { targetQuery: { count: 1, mean: 12, max: 12, sum: 12 }, sourceQuery: { count: 1, mean: 180, max: 180, sum: 180 } }
  }
});
const policy = (n) => ({ exception: `Policy validation failed for managed/user/${n}` });
const entries = [
  summary, object(100, 'SUCCESS', 'CONFIRMED', 'IGNORE', 1), object(110, 'SUCCESS', 'CONFIRMED', 'IGNORE', 2),
  object(120, 'SUCCESS', 'ABSENT', 'CREATE', 3, { targetObject: { userName: 'jane.doe' } }),
  object(130, 'FAILURE', 'ABSENT', 'CREATE', 44, policy(44)), object(140, 'FAILURE', 'ABSENT', 'CREATE', 5, policy(5)), start
];

test('a recon says who ran it, how it ended, what it changed and where the time went', () => {
  const { run } = buildRecon(R, entries);

  assert.deepEqual([run.mapping, run.startedBy, run.state, run.finished, run.durationMs], ['csv_user', 'admin-1', 'SUCCESS', true, 900]);
  assert.deepEqual([run.processed, run.failed, run.created, run.linked], [5, 2, 1, 1]);
  assert.deepEqual(run.situations, [{ situation: 'CONFIRMED', count: 2 }, { situation: 'ABSENT', count: 3 }]);
  assert.equal(run.phases[0].name, 'sourceQuery', 'the slowest phase comes first');
});

test('objects are grouped by what was found and done: failures, then changes, then the rest', () => {
  const { groups } = buildRecon(R, entries);

  assert.deepEqual(groups.map((group) => [group.situation, group.action, group.status, group.count]), [
    ['ABSENT', 'CREATE', 'FAILURE', 2], ['ABSENT', 'CREATE', 'SUCCESS', 1], ['CONFIRMED', 'IGNORE', 'SUCCESS', 2]
  ]);
  assert.match(groups[0].meaning, /no matching target/);
});

test('the same failure on different objects is one problem', () => {
  const { problems } = buildRecon(R, entries);

  assert.equal(problems.length, 1);
  assert.equal(problems[0].count, 2);
  assert.match(problems[0].reason, /Policy validation failed/);
});

test('each object is named and carries what else was logged about it', () => {
  const activity = raw(125, { eventName: 'activity', objectId: 'managed/user/3', operation: 'CREATE', status: 'SUCCESS' }, 'idm-activity');
  const { objects } = buildRecon(R, entries, { relatedEntries: [activity, raw(126, { eventName: 'activity', objectId: 'managed/user/33' }, 'idm-activity')] });
  const jane = objects.find((entry) => entry.targetId === 'managed/user/3');

  assert.equal(jane.name, 'jane.doe');
  assert.equal(jane.changed, true);
  assert.deepEqual(jane.evidence.map((entry) => entry.source), ['idm-activity']);
});

test('a recon with no summary yet is unfinished, not successful', () => {
  const { run } = buildRecon(R, [start]);

  assert.deepEqual([run.finished, run.state, run.failed], [false, '', null]);
});

test('entries of another recon and repeats are left out', () => {
  const other = recon(105, { entryType: 'entry', reconId: 'recon-9999', status: 'SUCCESS' });
  assert.equal(buildRecon(R, [...entries, entries[1], other]).objects.length, 5);
});

test('fetching a recon asks for its ID, then for what its requests logged and errors while it ran', async () => {
  const calls = [];
  const client = { async query(params) { calls.push(params); return { data: { result: params.reconId ? entries : [] } }; } };

  const result = await traceRecon(client, { reconId: R, beginTime: at(-1000), endTime: at(5000) });

  assert.deepEqual(calls.map((call) => call.source), ['idm-recon', 'idm-everything', 'idm-core']);
  assert.deepEqual(calls[1].transactionIds, ['txn-12345678']);
  assert.equal(result.objects.length, 5);
});

test('a recon too big to list whole still has its failures and totals', async () => {
  const client = {
    async query(params) {
      if (params.queryFilter?.includes('FAILURE')) return { data: { result: [summary, entries[4]] } };
      if (params.reconId) return { data: { result: [entries[1]], pagedResultsCookie: 'more' } };
      return { data: { result: [] } };
    }
  };

  const result = await traceRecon(client, { reconId: R, maxPages: 1 });

  assert.equal(result.truncated, true);
  assert.equal(result.run.processed, 5);
  assert.equal(result.problems.length, 1);
});

test('extra detail that cannot be fetched does not lose the recon', async () => {
  const client = { async query(params) { if (!params.reconId) throw new Error('rate limited'); return { data: { result: entries } }; } };

  assert.equal((await traceRecon(client, { reconId: R })).objects.length, 5);
});

test('recons are listed latest first, one line each', async () => {
  const later = recon(5000, { entryType: 'start', reconId: 'recon-later-1' });
  const client = { async query() { return { data: { result: [start, summary, later] } }; } };

  const { runs } = await listRecons(client, {});

  assert.deepEqual(runs.map((run) => [run.reconId, run.finished, run.failed]), [['recon-later-1', false, null], [R, true, 2]]);
});

test('a policy failure names the field and the rule it broke', () => {
  const refused = object(150, 'FAILURE', 'ABSENT', 'CREATE', 6, {
    exception: 'org.forgerock.json.resource.ForbiddenException: Policy validation failed',
    messageDetail: { code: 403, message: 'Policy validation failed', detail: { result: false, failedPolicyRequirements: [
      { property: 'mail', policyRequirements: [{ policyRequirement: 'VALID_EMAIL_ADDRESS_FORMAT' }] }, { property: 'sn', policyRequirements: [{ policyRequirement: 'REQUIRED' }] }
    ] } }
  });

  assert.equal(buildRecon(R, [refused]).problems[0].reason, 'Policy validation failed. mail: VALID_EMAIL_ADDRESS_FORMAT; sn: REQUIRED');
});

// ── Shapes seen in a real tenant ────────────────────────────────────────
const finished = (progress, extra = {}) => recon(900, { entryType: 'summary', status: 'SUCCESS', messageDetail: { state: 'SUCCESS', progress }, ...extra });
const written = (n) => raw(125, { eventName: 'activity', objectId: `managed/user/${n}`, operation: 'UPDATE' }, 'idm-activity');
const linked = [1, 2, 3].map((n) => object(100 + n, 'SUCCESS', 'CONFIRMED', 'UPDATE', n));

test('a failure is told without its Java stack, with the broken policy from the entry itself', () => {
  const refused = object(150, 'FAILURE', 'ABSENT', 'CREATE', 6, {
    message: 'Policy validation failed',
    exception: 'org.forgerock.openidm.sync.SynchronizationException: Policy validation failed\n\tat org.forgerock.openidm.sync.SyncOperation.create(SyncOperation.java:1268)\nCaused by: x',
    messageDetail: { result: false, failedPolicyRequirements: [{ property: 'mail', policyRequirements: [{ policyRequirement: 'VALID_EMAIL_ADDRESS_FORMAT' }] }] }
  });
  const schema = object(151, 'FAILURE', 'ABSENT', 'CREATE', 7, {
    message: 'Object Class Violation: missing "sn"', messageDetail: { reason: 'objectClassViolation', parameters: { violations: [] } }
  });

  assert.deepEqual(buildRecon(R, [refused, schema]).problems.map((problem) => problem.reason).sort(),
    ['Object Class Violation: missing "sn"', 'Policy validation failed. mail: VALID_EMAIL_ADDRESS_FORMAT']);
});

test('a linked object IDM compared but did not update is not a change', () => {
  const none = buildRecon(R, [...linked, finished({ target: { updated: 0, unchanged: 3 } })]);
  const one = buildRecon(R, [...linked, finished({ target: { updated: 1, unchanged: 2 } })], { relatedEntries: [written(2)] });
  const unknown = buildRecon(R, [...linked, finished({ target: { updated: 1, unchanged: 2 } })]);

  assert.deepEqual(none.objects.map((entry) => entry.changed), [false, false, false]);
  assert.deepEqual(one.objects.filter((entry) => entry.changed).map((entry) => entry.targetId), ['managed/user/2']);
  assert.deepEqual(one.groups.map((group) => [group.count, group.changed]), [[1, true], [2, false]]);
  assert.equal(unknown.objects.every((entry) => entry.changed), true, 'when it cannot tell which, none is hidden');
});

test('what IDM only reports needs attention, and comes before what changed', () => {
  const ambiguous = object(160, 'SUCCESS', 'AMBIGUOUS', 'REPORT', 8, { targetObjectId: null, ambiguousTargetObjectIds: 'id-1, id-2' });
  const { groups, objects } = buildRecon(R, [entries[3], ambiguous]);

  assert.deepEqual(groups.map((group) => [group.situation, group.attention]), [['AMBIGUOUS', true], ['ABSENT', false]]);
  assert.deepEqual(objects.find((entry) => entry.attention).ambiguousTargetIds, ['id-1', 'id-2']);
});

test('a cancelled recon says so without repeating its totals as a problem', () => {
  const { run } = buildRecon(R, [recon(900, { entryType: 'summary', status: 'FAILURE', message: 'SOURCE_IGNORED: 0 ABSENT: 366', messageDetail: { state: 'CANCELED' } })]);
  assert.deepEqual([run.state, run.problem], ['CANCELED', '']);
});

test('a server error logged many times is one line with a count', () => {
  const warning = (ms) => ({ timestamp: at(ms), source: 'idm-core', type: 'text/plain', payload: 'WARNING: Failed to create target object' });
  assert.deepEqual(buildRecon(R, entries, { serverErrors: [warning(1), warning(2)] }).serverErrors.map((line) => line.count), [2]);
});

// ── Comparing runs ──────────────────────────────────────────────────────
const { compareRecons, compareWithPrevious } = require('../../src/logs/recon');
const P = 'recon-0000-0001';
const inRun = (reconId, row) => ({ ...row, payload: { ...row.payload, reconId } });
const ok = (n) => object(100, 'SUCCESS', 'CONFIRMED', 'IGNORE', n);
const bad = (n, message = 'Policy failed') => object(100, 'FAILURE', 'ABSENT', 'CREATE', n, { message });
const idsOf = (list) => list.map((item) => item.id.split('/').pop());

test('comparing runs separates new, changed, remaining, fixed and unseen problems', () => {
  const before = [ok(1), bad(2), bad(3), bad(4), bad(5)].map((row) => inRun(P, row));
  const now = [bad(1), bad(2), bad(3, 'Script error'), ok(4), bad(6)];
  const result = compareRecons(buildRecon(R, now), buildRecon(P, before));

  assert.deepEqual([idsOf(result.started), idsOf(result.changed), idsOf(result.remaining), idsOf(result.fixed), idsOf(result.unseen)],
    [['1', '6'], ['3'], ['2'], ['4'], ['5']]);
  assert.deepEqual(result.started.map((item) => item.before), ['no problem', 'not in that run']);
  assert.deepEqual([result.changed[0].before, result.changed[0].reason], ['Policy failed', 'Script error']);
});

test('the same failure with another generated ID in it is still the same problem', () => {
  const text = (id) => `Entry ${id}-9385-47d3-91e9-09825fe66b3e violates the schema`;
  const result = compareRecons(buildRecon(R, [bad(1, text('6fe2636f'))]), buildRecon(P, [inRun(P, bad(1, text('aaaa1111')))]));
  assert.deepEqual([result.remaining.length, result.changed.length], [1, 0]);
});

function reconTenant(runs) {
  const calls = [];
  return { calls, async query(params) {
    calls.push(params);
    if (params.reconId) return { data: { result: runs[params.reconId] || [] } };
    const [from, to] = [Date.parse(params.beginTime), Date.parse(params.endTime)];
    const summaries = Object.values(runs).flat().filter((row) => row.payload.entryType === 'summary' && Date.parse(row.timestamp) > from && Date.parse(row.timestamp) <= to);
    return { data: { result: summaries } };
  } };
}
const DAY = 24 * 60 * 60 * 1000;
const run = (reconId, ms, state, rows) => [...rows, recon(100, { entryType: 'summary', status: 'SUCCESS', messageDetail: { state, started: at(ms), ended: at(ms + 900) } })]
  .map((row) => ({ ...inRun(reconId, row), timestamp: at(ms + 900) }));

test('the previous run is the last complete one of the same mapping, days back if need be', async () => {
  const client = reconTenant({
    [R]: run(R, 0, 'SUCCESS', [bad(1)]),
    'recon-cancelled': run('recon-cancelled', -60_000, 'CANCELED', []),
    [P]: run(P, -2.5 * DAY, 'SUCCESS', [ok(1)]),
    'recon-older-one': run('recon-older-one', -2.6 * DAY, 'SUCCESS', [])
  });
  const result = await compareWithPrevious(client, { reconId: R });

  assert.equal(result.previous.reconId, P);
  assert.deepEqual(idsOf(result.started), ['1']);
  for (const call of client.calls.filter((entry) => entry.beginTime)) assert.ok(Date.parse(call.endTime) - Date.parse(call.beginTime) < DAY);
});

test('with nothing to compare with, it says so within a week of searches', async () => {
  const client = reconTenant({ [R]: run(R, 0, 'SUCCESS', []) });
  assert.equal((await compareWithPrevious(client, { reconId: R })).previous, null);
  assert.equal(client.calls.length, 8);
});

test('a mapping name cannot break out of the filter', async () => {
  const rows = run(R, 0, 'SUCCESS', []).map((row) => ({ ...row, payload: { ...row.payload, mapping: 'x" or /a pr' } }));
  await assert.rejects(compareWithPrevious(reconTenant({ [R]: rows }), { reconId: R }), /must not contain quotes/);
});

test('looking back for the run before leaves no gap between days', async () => {
  const windows = [];
  const client = { query: async ({ beginTime, endTime, queryFilter }) => {
    if (queryFilter?.includes('/payload/mapping eq')) { windows.push([Date.parse(beginTime), Date.parse(endTime)]); return { data: { result: [] } }; }
    return { data: { result: [{ timestamp: '2026-12-24T02:00:00Z', source: 'idm-recon', type: 'application/json', payload: { eventName: 'recon', entryType: 'start', reconId: 'recon-12345', mapping: 'csv_user', transactionId: 'txn-12345/0' } }] } };
  } };
  await compareWithPrevious(client, { reconId: 'recon-12345', beginTime: '2026-12-24T00:00:00Z', endTime: '2026-12-24T12:00:00Z' });
  assert.equal(windows.length, 7);
  for (let i = 1; i < windows.length; i++) assert.ok(windows[i][1] >= windows[i - 1][0]);
  assert.ok(windows.every(([begin, end]) => end - begin <= 24 * 60 * 60 * 1000));
});

test('a record known only by its target in one run is matched with the other run', () => {
  const missing = object(100, 'SUCCESS', 'SOURCE_MISSING', 'REPORT', 1, { sourceObjectId: null });
  const there = compareRecons(buildRecon(R, [ok(1)]), buildRecon(P, [inRun(P, missing)]));
  assert.deepEqual([there.fixed.length, there.unseen.length], [1, 0]);
  const gone = compareRecons(buildRecon(R, [missing]), buildRecon(P, [inRun(P, ok(1))]));
  assert.deepEqual(gone.started.map((item) => item.before), ['no problem']);
});
