/**
 * Names for the IDs that fill IDM and AM logs, learnt from the entries that
 * are already loaded: a login event has both the username and the user's ID,
 * and so does an object in a recon. Names stay in this browser tab.
 */
const UUID = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const WHOLE_UUID = new RegExp(`^${UUID.source}$`, 'i');

function idOfUser(value) {
  const text = String(Array.isArray(value) ? value[0] : value || '');
  const id = (text.match(/^(?:id|uid)=([^,]+),/) || [null, text])[1];
  return WHOLE_UUID.test(id) ? id.toLowerCase() : '';
}

/** Names one entry gives away: { id: name }. */
function namesInPayload(payload) {
  const names = {};
  if (!payload || typeof payload !== 'object') return names;

  // A finished login names the person and carries their ID.
  const principal = String(Array.isArray(payload.principal) ? payload.principal[0] : payload.principal || '').trim();
  const userId = idOfUser(payload.userId);
  if (/^AM-(TREE-)?LOGIN-COMPLETED$/.test(payload.eventName || '') && /^success/i.test(payload.result || '') &&
      userId && principal && !WHOLE_UUID.test(principal)) names[userId] = principal;

  // A whole user object, as recon and activity entries carry it.
  for (const object of [payload.targetObject, payload.sourceObject, payload.before, payload.after]) {
    if (object && typeof object === 'object' && WHOLE_UUID.test(object._id || '') && typeof object.userName === 'string') {
      names[object._id.toLowerCase()] = object.userName;
    }
  }

  // Nothing in the log names a service account; saying it is one still helps.
  if (userId && Array.isArray(payload.roles) && payload.roles.includes('internal/role/openidm-svcacct') && !names[userId]) {
    names[userId] = `service account ${userId.slice(0, 8)}`;
  }
  return names;
}

/** The text with every known ID replaced by its name. */
function withNames(text, names) {
  return String(text ?? '').replace(UUID, (id) => names[id.toLowerCase()] || id);
}

if (typeof module !== 'undefined') {
  module.exports = { namesInPayload, withNames };
}
