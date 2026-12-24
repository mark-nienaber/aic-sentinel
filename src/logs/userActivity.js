/**
 * Everything one person did or had done to them, across AM and IDM, as one
 * list: sign-ins, changes to their account, recons and syncs that touched it,
 * and the calls they made.
 *
 * AM logs people by username and IDM by ID, so whichever is given, the other
 * is learnt from the first entries found and searched for as well.
 */
const { normalizeLogEntry, traceIdOf, principalOf } = require('./logEntries');
const { createSignalDetector } = require('./signals');
const { nameIdentities, namesIn, isUserId } = require('./identities');
const { reasonOf } = require('./recon');
const { quoted } = require('../api/logClient');

const MAX_PAGES = 2; // for each search, 1000 entries a page
const MAX_IDENTITIES = 3; // the same username can exist in more than one realm
const SAME_THING_MS = 10 * 60 * 1000;
const MAX_FIELDS = 6;

const lower = (value) => String(value || '').toLowerCase();
const asList = (value) => (Array.isArray(value) ? value : []);
const objectsOf = (payload) => [payload.targetObject, payload.sourceObject, payload.before, payload.after].filter((object) => object && typeof object === 'object');
const userIdIn = (value) => (String(value || '').match(/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}/i) || [''])[0].toLowerCase();

/** The realm an entry belongs to: "/alpha" and managed/alpha_user/… are both "alpha". */
function realmOf(payload) {
  const managed = /^managed\/(\w+)_user\//.exec(payload.targetObjectId || payload.objectId || '');
  return managed ? lower(managed[1]) : lower(payload.realm).split('/').pop();
}

/**
 * Whether an entry is about this person, or made by them. With `realms`, only
 * the account with these IDs counts: someone in another realm can have the
 * same username.
 */
function createMatcher({ names, ids, realms = null }) {
  const isName = (value) => names.has(lower(value));
  const hasId = (value) => {
    const text = lower(value);
    return [...ids].some((id) => text.includes(id));
  };
  const isOther = (id) => Boolean(id) && !ids.has(id);
  const otherRealm = (payload) => Boolean(realms?.size) && Boolean(realmOf(payload)) && !realms.has(realmOf(payload));
  // A source ID can be a username, or a number that is someone else's username.
  const isSource = (payload) => [...names].some((name) => lower(payload.sourceObjectId).endsWith(`/${name}`)) &&
    !isOther(userIdIn(payload.targetObjectId)) && !objectsOf(payload).some((object) => object.userName);
  const about = (payload) => {
    if (hasId(payload.objectId) || hasId(payload.targetObjectId) || hasId(payload.sourceObjectId)) return true;
    if (realms && (isOther(userIdIn(payload.targetObjectId || payload.objectId)) || otherRealm(payload))) return false;
    return objectsOf(payload).some((object) => isName(object.userName)) || isSource(payload);
  };
  const by = (payload) => hasId(payload.userId) ||
    (isName(principalOf(payload)) && !(realms && (isOther(userIdIn(payload.userId)) || otherRealm(payload))));
  return { about, by };
}

function describe(row, match, lastNode) {
  const { payload, source } = row;
  const eventName = String(payload.eventName || '');
  const info = payload.entries?.[0]?.info || {};
  const about = match.about(payload);
  const by = match.by(payload);

  if (/^AM-(TREE-)?LOGIN-COMPLETED$/.test(eventName)) {
    if (!by) return null;
    const ok = /^success/i.test(payload.result || '');
    const stopped = !ok && lastNode.get(row.traceId);
    return {
      kind: 'sign-in', title: ok ? 'Signed in' : 'Could not sign in',
      detail: [info.treeName, stopped && `stopped at ${stopped}`].filter(Boolean).join(', '), tone: ok ? 'good' : 'bad'
    };
  }
  if (by && /^AM-SESSION-(LOGGED_OUT|DESTROYED|.*TIMED_OUT)$/.test(eventName)) {
    return { kind: 'sign-in', title: /TIMED_OUT/.test(eventName) ? 'Session timed out' : 'Session ended', detail: '', tone: '' };
  }

  if (eventName === 'recon' || eventName === 'sync') {
    if (!about || (payload.entryType && payload.entryType !== 'entry')) return null;
    const failed = Boolean(payload.status) && payload.status !== 'SUCCESS';
    return {
      kind: eventName, title: `${eventName === 'recon' ? 'Recon' : 'Sync'} ${failed ? 'failed' : 'compared the account'}`,
      detail: [[payload.situation, payload.action].filter(Boolean).join(', '), payload.mapping].filter(Boolean).join(' in '),
      note: failed ? reasonOf(payload) : '', tone: failed ? 'bad' : '', reconId: payload.reconId || ''
    };
  }

  if (source === 'idm-activity') {
    if (eventName.startsWith('relationship')) return null; // written alongside the change itself
    const operation = String(payload.operation || '').toUpperCase();
    const verb = { CREATE: 'created', DELETE: 'deleted' }[operation] || 'changed';
    const failed = Boolean(payload.status) && payload.status !== 'SUCCESS';
    const fields = asList(payload.changedFields).map((field) => String(field).replace(/^\//, ''));
    const shown = verb === 'changed' ? fields.slice(0, MAX_FIELDS).join(', ') + (fields.length > MAX_FIELDS ? ` and ${fields.length - MAX_FIELDS} more` : '') : '';
    if (about) {
      return {
        kind: 'account', title: verb === 'changed' && payload.passwordChanged === true ? 'Password changed' : `Account ${verb}`,
        detail: shown, tone: failed ? 'bad' : '', by: by ? '' : principalOf({ userId: payload.runAs || payload.userId })
      };
    }
    return by ? { kind: 'action', title: `${verb[0].toUpperCase()}${verb.slice(1)} another object`, detail: String(payload.objectId || '').split('/').slice(0, -1).join('/'), tone: failed ? 'bad' : '' } : null;
  }

  const path = String(payload.http?.request?.path || '').split('?')[0];
  const status = Number(payload.response?.statusCode) || 0;
  if (by && path && (status || source === 'idm-access') && !/\/authenticate$/.test(path)) {
    // Calls to the same place read as one line, whichever object they name.
    const place = path.replace(/^https?:\/\/[^/]+/, '').replace(/\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?=\/|$)/gi, '/…');
    const refused = status >= 400;
    return { kind: 'request', title: refused ? `Request refused (${status})` : 'Made a request', detail: `${payload.http.request.method || ''} ${place}`.trim(), tone: refused ? 'bad' : '' };
  }
  if (by && /^(AM-)?CONFIG/.test(eventName)) {
    return { kind: 'action', title: 'Changed configuration', detail: String(payload.objectId || '').split(',')[0], tone: '' };
  }
  return null;
}

/**
 * Returns { steps, totals, addresses, risks }. Each step is { at, until, count,
 * kind, title, detail, note, tone, by, requestId, reconId, risks }, oldest
 * first; the same thing repeated within ten minutes is one step with a count.
 * `realms` limits it to the account with these IDs, see createMatcher.
 */
function buildUserActivity({ names, ids, realms = null }, rawEntries, { signals } = {}) {
  const match = createMatcher({ names: new Set([...names].map(lower)), ids: new Set([...ids].map(lower)), realms });
  const seen = new Set();
  const rows = [];
  for (const raw of rawEntries) {
    const row = normalizeLogEntry(raw);
    const key = row && (row.payload._id || JSON.stringify(raw));
    if (!row || seen.has(key) || !(match.about(row.payload) || match.by(row.payload))) continue;
    seen.add(key);
    rows.push(row);
  }
  rows.sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

  const detector = createSignalDetector(signals);
  detector.observe(rows);
  const lastNode = new Map();
  // AM can log one login twice, as a login and as the journey it ran.
  const loginKey = (row) => `${row.traceId}|${row.payload.result}`;
  const journeyLogins = new Set(rows.filter((row) => row.traceId && row.payload.eventName === 'AM-TREE-LOGIN-COMPLETED').map(loginKey));
  const carriedRisks = new Map(); // from the entry left out to the one shown
  const steps = [];
  const totals = { signIns: 0, failedSignIns: 0, accountChanges: 0, recons: 0, requests: 0 };
  const addresses = new Set();
  const risks = new Map();
  for (const row of rows) {
    let flagged = detector.annotate(row).risks;
    const { payload } = row;
    if (payload.eventName === 'AM-LOGIN-COMPLETED' && journeyLogins.has(loginKey(row))) {
      carriedRisks.set(loginKey(row), flagged);
      continue;
    }
    if (payload.eventName === 'AM-TREE-LOGIN-COMPLETED') flagged = [...(carriedRisks.get(loginKey(row)) || []), ...flagged];
    const info = payload.entries?.[0]?.info || {};
    if (payload.eventName === 'AM-NODE-LOGIN-COMPLETED') lastNode.set(row.traceId, `${info.displayName || info.nodeType} (${info.nodeOutcome ?? ''})`);
    if (match.by(payload)) for (const ip of [payload.client?.ip, info.ipAddress]) if (ip) addresses.add(ip);
    const step = describe(row, match, lastNode);
    for (const risk of flagged) risks.set(risk.id, risk);
    if (!step) continue;

    if (step.kind === 'sign-in' && step.tone) totals[step.tone === 'good' ? 'signIns' : 'failedSignIns']++;
    if (step.kind === 'account') totals.accountChanges++;
    if (step.kind === 'recon' || step.kind === 'sync') totals.recons++;
    if (step.kind === 'request') totals.requests++;

    const previous = steps[steps.length - 1];
    const same = previous && ['kind', 'title', 'detail', 'note', 'by', 'reconId'].every((field) => (previous[field] || '') === (step[field] || '')) &&
      Date.parse(row.timestamp) - Date.parse(previous.until) <= SAME_THING_MS;
    if (same) {
      previous.count++;
      previous.until = row.timestamp;
      for (const risk of flagged) if (!previous.risks.some((known) => known.id === risk.id)) previous.risks.push(risk);
    } else {
      steps.push({ at: row.timestamp, until: row.timestamp, count: 1, note: '', by: '', reconId: '', ...step, requestId: row.traceId || '', transactionId: row.transactionId || '', risks: [...flagged] });
    }
  }
  return { steps, totals, addresses: [...addresses], risks: [...risks.values()] };
}

function searchesFor({ name, id }) {
  if (name) {
    const value = quoted(name, 'Username');
    return [
      { source: 'am-everything', queryFilter: `/payload/principal eq ${value}` },
      {
        source: 'idm-everything',
        queryFilter: ['targetObject', 'sourceObject', 'before', 'after'].map((object) => `/payload/${object}/userName eq ${value}`)
          .concat(`/payload/sourceObjectId co ${quoted(`/${name}`, 'Username')}`).join(' or ')
      }
    ];
  }
  const value = quoted(id, 'User ID');
  return [
    { source: 'am-everything', queryFilter: `/payload/userId co ${value}` },
    {
      source: 'idm-everything',
      // Whoever starts a recon is on every entry of it, which says nothing about them.
      queryFilter: `/payload/objectId co ${value} or /payload/targetObjectId co ${value} or /payload/sourceObjectId co ${value} or ` +
        `(/payload/userId eq ${value} and !(/payload/eventName eq "recon"))`
    }
  ];
}

/**
 * Fetch one person's activity by username or ID, at most 24 hours of it.
 * Resolves to buildUserActivity's result plus { user, usernames, ids, names,
 * truncated, nameSkipped }: `nameSkipped` when only the ID could be searched
 * for, so failed sign-ins may be missing. Rejects with the client's LogApiError.
 */
async function traceUser(client, { user, beginTime, endTime, signals } = {}) {
  const names = new Set();
  const ids = new Set();
  const entries = [];
  let truncated = false;
  let nameSkipped = false;

  const search = async (identity) => {
    const found = await Promise.all(searchesFor(identity).map(async (query) => {
      const results = [];
      let cookie;
      for (let page = 0; page < MAX_PAGES; page++) {
        const { data } = await client.query({ ...query, beginTime, endTime, cookie });
        results.push(...asList(data?.result));
        cookie = data?.pagedResultsCookie;
        if (!cookie) return results;
      }
      truncated = true;
      return results;
    }));
    entries.push(...found.flat());
  };

  if (isUserId(user)) {
    ids.add(user.toLowerCase());
    await search({ id: user.toLowerCase() });
    const name = namesIn(entries)[user.toLowerCase()];
    if (name && !name.startsWith('service account ')) {
      names.add(name);
      try {
        await search({ name });
      } catch (error) {
        // The name comes from the log, so it can hold anything. What the ID found still counts.
        if (error?.kind !== 'bad_request') throw error;
        nameSkipped = true;
      }
    }
  } else {
    names.add(user);
    await search({ name: user });
    for (const [id, name] of Object.entries(namesIn(entries))) if (lower(name) === lower(user)) ids.add(id);
    // An account found only as the target of a change or recon.
    for (const { payload } of entries) {
      if (payload && objectsOf(payload).some((object) => lower(object.userName) === lower(user))) {
        const id = userIdIn(payload.targetObjectId || payload.objectId);
        if (id) ids.add(id);
      }
    }
    if (ids.size > MAX_IDENTITIES) truncated = true;
    for (const id of [...ids].slice(0, MAX_IDENTITIES)) await search({ id });
  }

  let realms = null;
  if (isUserId(user)) {
    const own = createMatcher({ names: new Set(), ids });
    realms = new Set(entries.map((raw) => raw?.payload).filter((payload) => payload && typeof payload === 'object' && (own.about(payload) || /^id=/.test(payload.userId || '') && own.by(payload)))
      .map(realmOf).filter(Boolean));
  }
  const activity = buildUserActivity({ names, ids, realms }, entries, { signals });
  const others = activity.steps.filter((step) => step.by).map((step) => ({ id: step.by, transactionId: step.transactionId }));
  const known = await nameIdentities(client, others, { known: entries, beginTime, endTime });
  return { user, usernames: [...names], ids: [...ids], names: known, ...activity, truncated, nameSkipped };
}

module.exports = { buildUserActivity, traceUser };
