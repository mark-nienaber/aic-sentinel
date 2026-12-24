/**
 * One IDM reconciliation, put back together from its audit entries: what was
 * compared, what was found, what changed and why anything failed.
 *
 * IDM ties a recon's entries together by `reconId`. The same facts are behind
 * openidm/recon/<id> and openidm/recon/assoc/<id>, but those need an admin
 * token; the audit log does not.
 */
const { normalizeLogEntry, traceIdOf, principalOf } = require('./logEntries');
const { situations: SITUATIONS, actions: ACTIONS } = require('../data/reconciliation.json');

const CHANGING_ACTIONS = new Set(['CREATE', 'UPDATE', 'DELETE', 'LINK', 'UNLINK']);
// Left for someone to sort out, unless the mapping dealt with it.
const NEEDS_ATTENTION = new Set(['AMBIGUOUS', 'SOURCE_MISSING', 'MISSING', 'FOUND_ALREADY_LINKED', 'LINK_ONLY', 'SOURCE_TARGET_CONFLICT']);
const MAX_REASON_LENGTH = 600;
const MAX_EVIDENCE = 5;
const MAX_PAGES = 5; // 1000 entries a page

const timeOf = (row) => Date.parse(row.timestamp) || 0;
const failed = (status) => Boolean(status) && status !== 'SUCCESS';

/** A failed policy check as "mail: VALID_EMAIL_ADDRESS_FORMAT", or '' if it is not one. */
function policyFailures(detail) {
  const failures = Array.isArray(detail?.failedPolicyRequirements) ? detail.failedPolicyRequirements : [];
  return failures.map(({ property, policyRequirements }) => {
    const rules = (Array.isArray(policyRequirements) ? policyRequirements : []).map((rule) => rule?.policyRequirement).filter(Boolean);
    return `${property || 'object'}: ${rules.join(', ') || 'not valid'}`;
  }).join('; ');
}

/** The first line of an exception, without the Java class and the stack below it. */
function headline(text) {
  return String(text).split(/\r?\n/)[0].replace(/^(?:[a-z_]\w*\.)+[A-Z][\w$]*: /, '').trim();
}

/** Why an object failed, in the words IDM logged. */
function reasonOf(payload) {
  const parts = [];
  const add = (text) => {
    if (text && !parts.some((part) => part.includes(text))) parts.push(text);
  };
  const detail = payload.messageDetail;
  add(headline(payload.message || ''));
  add(headline(payload.exception || ''));
  if (typeof detail === 'string') add(headline(detail));
  else if (detail) {
    if (typeof detail.message === 'string') add(headline(detail.message));
    // IDM puts the broken policies either in the detail or one level down.
    add(policyFailures(detail) || policyFailures(detail.detail) || (typeof detail.detail === 'string' ? headline(detail.detail) : ''));
    if (parts.length === 0) add(typeof detail.reason === 'string' ? detail.reason : JSON.stringify(detail));
  }
  return parts.join('. ').slice(0, MAX_REASON_LENGTH);
}

/** IDM logs the targets an ambiguous source matched as "id, id". */
function idsIn(value) {
  const ids = Array.isArray(value) ? value : String(value || '').split(',');
  return ids.map((id) => String(id).trim()).filter(Boolean);
}

/**
 * Which linked objects an UPDATE really changed. IDM logs the action for every
 * linked object it compares, so the run's own total and the activity log
 * decide. Returns a test for one recon entry.
 */
function createUpdateCheck(run, entries, related) {
  const compared = entries.filter(isLinkedUpdate);
  const written = new Set(related
    .filter(({ source, payload }) => source === 'idm-activity' && /^(UPDATE|PATCH)$/i.test(payload.operation || ''))
    .map(({ payload }) => payload.objectId));
  const known = compared.filter((payload) => written.has(payload.targetObjectId)).length;
  if (run.finished && run.updated === 0) return () => false;
  if (run.finished && known >= run.updated) return (payload) => written.has(payload.targetObjectId);
  return () => true; // cannot tell which, so hide none of them
}

const isLinkedUpdate = (payload) => payload.action === 'UPDATE' && payload.situation === 'CONFIRMED' && !failed(payload.status);

/** The same failure on different objects reads the same once IDs are out of it. */
function reasonKey(reason) {
  return reason.replace(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/gi, '…').replace(/\d+/g, '#');
}

function nameIn(object) {
  if (!object || typeof object !== 'object') return '';
  const name = object.userName || object.__NAME__ || object.name || object.mail;
  return typeof name === 'string' ? name : '';
}

/** What a run's start and summary entries say about it. */
function describeRun(reconId, rows) {
  const start = rows.find((row) => row.payload.entryType === 'start');
  const summary = rows.find((row) => row.payload.entryType === 'summary');
  const any = start || summary || rows[0];
  const detail = summary?.payload.messageDetail || {};
  const target = detail.progress?.target || {};
  const counted = detail.statusSummary || {};
  const startedAt = detail.started || start?.timestamp || null;
  const situations = Object.entries(detail.situationSummary || {})
    .filter(([, count]) => count > 0)
    .map(([situation, count]) => ({ situation, count }));

  return {
    reconId,
    mapping: any?.payload.mapping || '',
    startedBy: any ? principalOf(any.payload) : '',
    startedAt,
    endedAt: detail.ended || summary?.timestamp || null,
    durationMs: Number.isFinite(detail.duration) ? detail.duration : null,
    finished: Boolean(summary),
    state: detail.state || summary?.payload.status || '',
    stage: detail.stageDescription || '',
    // The message of a summary is only its totals; what went wrong is in the exception.
    problem: summary && failed(summary.payload.status) ? headline(summary.payload.exception || '').slice(0, MAX_REASON_LENGTH) : '',
    processed: summary ? Object.values(counted).reduce((sum, count) => sum + count, 0) : null,
    failed: summary ? (counted.FAILURE ?? 0) : null,
    created: target.created ?? 0,
    updated: target.updated ?? 0,
    deleted: target.deleted ?? 0,
    linked: detail.progress?.links?.created ?? 0,
    situations,
    attention: situations.filter(({ situation }) => NEEDS_ATTENTION.has(situation))
  };
}

/**
 * Returns { reconId, run, groups, problems, objects, related, truncated }.
 * - `run`: see describeRun, plus `phases` and the two queries.
 * - `groups`: [{ situation, action, status, count, meaning, check, did }],
 *   failures first, then what needs attention, then changes, then the rest.
 * - `problems`: [{ reason, count, objects }], the commonest reason first.
 * - `objects`: one per object compared, each with `evidence`: what else the
 *   recon's requests logged about it.
 */
function buildRecon(reconId, rawEntries, { relatedEntries = [], serverErrors = [] } = {}) {
  const seen = new Set();
  const rows = [];
  for (const raw of rawEntries) {
    const row = normalizeLogEntry(raw);
    const key = row && (row.payload._id || JSON.stringify(raw));
    if (!row || row.payload.reconId !== reconId || seen.has(key)) continue;
    seen.add(key);
    rows.push(row);
  }
  rows.sort((a, b) => timeOf(a) - timeOf(b));

  const related = relatedEntries.map(normalizeLogEntry)
    .filter((row) => row && row.payload.reconId !== reconId)
    .sort((a, b) => timeOf(a) - timeOf(b));
  const brief = ({ timestamp, source, level, message }) => ({ timestamp, source, level, message });

  const run = describeRun(reconId, rows);
  const summary = rows.find((row) => row.payload.entryType === 'summary')?.payload.messageDetail || {};
  run.queries = { source: summary.parameters?.sourceQuery || null, target: summary.parameters?.targetQuery || null };
  run.phases = Object.entries(summary.durationSummary || {})
    .map(([name, { count, mean, max, sum }]) => ({ name, count, mean, max, sum }))
    .sort((a, b) => b.sum - a.sum);

  const entries = rows.filter((row) => row.payload.entryType === 'entry');
  const wasUpdated = createUpdateCheck(run, entries.map((row) => row.payload), related);
  const objects = entries.map((row) => {
    const { payload } = row;
    const ids = [payload.sourceObjectId, payload.targetObjectId].filter(Boolean);
    const isFailed = failed(payload.status);
    const unchanged = isLinkedUpdate(payload) && !wasUpdated(payload);
    const changed = !isFailed && !unchanged && CHANGING_ACTIONS.has(payload.action);
    return {
      at: row.timestamp,
      status: payload.status || '',
      failed: isFailed,
      changed,
      unchanged,
      attention: !isFailed && !changed && NEEDS_ATTENTION.has(payload.situation),
      situation: payload.situation || '',
      action: payload.action || '',
      reconciling: payload.reconciling || '',
      sourceId: payload.sourceObjectId || '',
      targetId: payload.targetObjectId || '',
      name: nameIn(payload.targetObject) || nameIn(payload.sourceObject),
      ambiguousTargetIds: idsIn(payload.ambiguousTargetObjectIds),
      reason: isFailed ? reasonOf(payload) : '',
      evidence: related
        .filter((other) => ids.some((id) => other.payload.objectId === id || String(other.payload.http?.request?.path || '').endsWith(`/${id}`) ||
          (other.payload.sourceObjectId === id || other.payload.targetObjectId === id)))
        .slice(0, MAX_EVIDENCE).map(brief),
      payload
    };
  });

  const groups = new Map();
  const problems = new Map();
  for (const object of objects) {
    const key = [object.status, object.situation, object.action, object.unchanged ? 'unchanged' : ''].join('|');
    if (!groups.has(key)) {
      const known = SITUATIONS[object.situation] || {};
      groups.set(key, {
        key, situation: object.situation, action: object.action, status: object.status, failed: object.failed, changed: object.changed,
        unchanged: object.unchanged, attention: object.attention,
        count: 0, meaning: known.meaning || '', check: known.check || '', did: object.failed ? '' : object.unchanged ? 'compared them and found nothing to update' : ACTIONS[object.action] || ''
      });
    }
    groups.get(key).count++;
    object.group = key;
    if (object.failed) {
      const reason = object.reason || 'IDM logged no reason';
      const problem = problems.get(reasonKey(reason)) || { reason, count: 0, objects: [] };
      problem.count++;
      if (problem.objects.length < MAX_EVIDENCE) problem.objects.push(object.name || object.sourceId || object.targetId);
      problems.set(reasonKey(reason), problem);
    }
  }
  const rank = (group) => (group.failed ? 0 : group.attention ? 1 : group.changed ? 2 : group.check ? 3 : 4);

  return {
    reconId,
    run,
    groups: [...groups.values()].sort((a, b) => rank(a) - rank(b) || b.count - a.count),
    problems: [...problems.values()].sort((a, b) => b.count - a.count),
    objects,
    related: related.map(brief),
    serverErrors: countRepeats(serverErrors.map(normalizeLogEntry).filter(Boolean).sort((a, b) => timeOf(a) - timeOf(b)).map(brief))
  };
}

/** One line for each different message, with how often it was logged. */
function countRepeats(lines) {
  const byMessage = new Map();
  for (const line of lines) {
    const known = byMessage.get(line.message);
    if (known) known.count++;
    else byMessage.set(line.message, { ...line, count: 1 });
  }
  return [...byMessage.values()];
}

async function fetchAll(client, query, maxPages) {
  const entries = [];
  let cookie;
  let pages = 0;
  do {
    const { data } = await client.query({ ...query, cookie });
    if (Array.isArray(data?.result)) entries.push(...data.result);
    cookie = data?.pagedResultsCookie || null;
    pages++;
  } while (cookie && pages < maxPages);
  return { entries, truncated: Boolean(cookie) };
}

/**
 * Fetch one recon and everything around it: its own entries, what its
 * requests logged elsewhere in IDM, and errors IDM wrote while it ran.
 * A recon too large to list whole still has its totals and all its failures.
 */
async function traceRecon(client, { reconId, beginTime, endTime, maxPages = MAX_PAGES } = {}) {
  const window = { beginTime, endTime };
  const own = await fetchAll(client, { source: 'idm-recon', reconId, ...window }, maxPages);
  if (own.truncated) {
    const rest = await fetchAll(client, {
      source: 'idm-recon', reconId, queryFilter: '/payload/status eq "FAILURE" or /payload/entryType eq "summary"', ...window
    }, 2);
    own.entries.push(...rest.entries);
  }
  if (own.entries.length === 0) return { ...buildRecon(reconId, []), truncated: false };

  const transactionIds = [...new Set(own.entries.map((raw) => traceIdOf(raw?.payload?.transactionId)).filter(Boolean))].slice(0, 5);
  const times = own.entries.map((raw) => Date.parse(raw.timestamp)).filter(Number.isFinite);
  const around = {
    beginTime: new Date(Math.min(...times) - 5000).toISOString(),
    endTime: new Date(Math.min(Math.max(...times) + 5000, Date.now())).toISOString()
  };
  // Both are extra detail: a recon is still worth showing without them.
  const optional = (promise) => promise.catch(() => ({ entries: [] }));
  const [related, errors] = await Promise.all([
    transactionIds.length === 0 ? { entries: [] } : optional(fetchAll(client, {
      source: 'idm-everything', transactionIds, queryFilter: '!(/payload/eventName eq "recon")', ...around
    }, 2)),
    optional(fetchAll(client, { source: 'idm-core', queryFilter: '/payload sw "SEVERE" or /payload sw "WARNING"', ...around }, 1))
  ]);

  return { ...buildRecon(reconId, own.entries, { relatedEntries: related.entries, serverErrors: errors.entries }), truncated: own.truncated };
}

/** Every recon that started or finished in the window, latest first. */
async function listRecons(client, { beginTime, endTime } = {}) {
  const { entries, truncated } = await fetchAll(client, {
    source: 'idm-recon', queryFilter: '/payload/entryType eq "start" or /payload/entryType eq "summary"', beginTime, endTime
  }, 3);
  const byRecon = new Map();
  for (const raw of entries) {
    const row = normalizeLogEntry(raw);
    const id = row?.payload.reconId;
    if (!id) continue;
    if (!byRecon.has(id)) byRecon.set(id, []);
    byRecon.get(id).push(row);
  }
  const runs = [...byRecon].map(([id, rows]) => describeRun(id, rows))
    .sort((a, b) => Date.parse(b.startedAt || b.endedAt) - Date.parse(a.startedAt || a.endedAt));
  return { runs, truncated };
}

module.exports = { buildRecon, traceRecon, listRecons };
