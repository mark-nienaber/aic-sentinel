/**
 * Who is behind an ID. IDM logs name people and service accounts only by ID;
 * other entries of the same period often give the name away.
 */
const { namesInPayload } = require('../../public/js/utils/names');
const { traceIdOf } = require('./logEntries');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_LOOKUPS = 10;

const isUserId = (value) => UUID.test(String(value || ''));

/** Every name these entries give away: { id: name }. A real name beats "service account …". */
function namesIn(rawEntries) {
  const names = {};
  for (const raw of rawEntries) {
    for (const [id, name] of Object.entries(namesInPayload(raw?.payload))) {
      if (!names[id] || !name.startsWith('service account ')) names[id] = name;
    }
  }
  return names;
}

/**
 * Names for the people or service accounts behind some requests.
 *
 * `seen` lists { id, transactionId }: an ID and a request it made. `known`
 * holds entries already fetched, which are read first. Costs at most two
 * calls to the tenant, none when everything is known. A name that cannot be
 * found is left out; it never fails.
 */
async function nameIdentities(client, seen, { known = [], beginTime, endTime } = {}) {
  const names = namesIn(known);
  const requestOf = new Map();
  for (const { id, transactionId } of seen) {
    const key = String(id || '').toLowerCase();
    if (isUserId(key) && !names[key] && !requestOf.has(key)) requestOf.set(key, traceIdOf(transactionId));
  }
  const missing = () => [...requestOf.keys()].filter((id) => !names[id]).slice(0, MAX_LOOKUPS);
  const learn = async (query) => {
    try {
      const { data } = await client.query({ beginTime, endTime, ...query });
      const found = namesIn(Array.isArray(data?.result) ? data.result : []);
      for (const [id, name] of Object.entries(found)) names[id] = names[id] || name;
    } catch { /* an ID without a name is still an answer */ }
  };

  // The request itself says whether a service account made it.
  const transactionIds = missing().map((id) => requestOf.get(id)).filter(Boolean);
  if (transactionIds.length > 0) await learn({ source: 'idm-access', transactionIds });
  // A person has signed in, usually within the same day.
  const people = missing();
  if (people.length > 0) {
    await learn({
      source: 'am-authentication',
      queryFilter: `/payload/eventName eq "AM-TREE-LOGIN-COMPLETED" and (${people.map((id) => `/payload/userId co "${id}"`).join(' or ')})`
    });
  }
  return names;
}

module.exports = { nameIdentities, namesIn, isUserId };
