/**
 * Incidents: flagged rows that belong together, so six failed logins for one
 * user read as one thing to look at rather than six badges.
 */

const INCIDENT_SEVERITY = { high: 0, medium: 1, low: 2 };
// Failed logins, the brute force or password spray they add up to, and a
// login that follows them are one story about one user or address.
const LOGIN_STORY = new Set(['failed-login', 'brute-force', 'password-spray', 'login-after-failures']);
// Routine on its own: marked on the row, never an incident.
const NEVER_AN_INCIDENT = new Set(['service-login']);
const QUIET_GAP_MS = 10 * 60 * 1000;   // a longer silence starts a new incident
const MIN_LOW_RISK_ROWS = 3;           // a single low risk is not an incident

/**
 * Group rows (any order) by risk and subject. Returns incidents, most severe
 * first then most recent: [{ key, riskId, severity, subject, reason, count,
 * firstAt, lastAt, rowIds }]. `key` stays the same while the incident grows.
 */
function buildIncidents(rows, { quietGapMs = QUIET_GAP_MS } = {}) {
  const flagged = rows
    .filter((row) => row.risks && row.risks.length > 0)
    .map((row) => ({ row, time: Date.parse(row.timestamp) || 0 }))
    .sort((a, b) => a.time - b.time);

  const open = new Map();
  const incidents = [];
  for (const { row, time } of flagged) {
    const joined = new Set();
    for (const risk of row.risks.filter(({ id }) => !NEVER_AN_INCIDENT.has(id))) {
      const story = `${LOGIN_STORY.has(risk.id) ? 'login' : risk.id}|${risk.subject || ''}`;
      let incident = open.get(story);
      if (!incident || time - incident.lastTime > quietGapMs) {
        incident = {
          key: `${story}|${row.id}`, riskId: risk.id, severity: risk.severity, subject: risk.subject || '', reason: risk.reason,
          count: 0, firstAt: row.timestamp, lastAt: row.timestamp, lastTime: time, rowIds: []
        };
        open.set(story, incident);
        incidents.push(incident);
      }
      if (!joined.has(incident)) {
        joined.add(incident);
        incident.count += 1;
        incident.rowIds.push(row.id);
      }
      incident.lastAt = row.timestamp;
      incident.lastTime = time;
      if (INCIDENT_SEVERITY[risk.severity] <= INCIDENT_SEVERITY[incident.severity]) {
        incident.riskId = risk.id;
        incident.severity = risk.severity;
        incident.reason = risk.reason;
      } else if (risk.id === incident.riskId) {
        incident.reason = risk.reason; // the same pattern, still growing
      }
    }
  }

  return incidents
    .filter((incident) => incident.severity !== 'low' || incident.count >= MIN_LOW_RISK_ROWS)
    .sort((a, b) => INCIDENT_SEVERITY[a.severity] - INCIDENT_SEVERITY[b.severity] || b.lastTime - a.lastTime)
    .map(({ lastTime, ...incident }) => incident);
}

if (typeof module !== 'undefined') {
  module.exports = { buildIncidents };
}
