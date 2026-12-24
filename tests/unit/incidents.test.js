const test = require('node:test');
const assert = require('node:assert/strict');
const { buildIncidents } = require('../../public/js/utils/incidents');

const start = Date.parse('2026-12-24T10:00:00Z');
let nextId = 0;
const row = (seconds, ...risks) => ({ id: ++nextId, timestamp: new Date(start + seconds * 1000).toISOString(), risks });
const failed = (who) => ({ id: 'failed-login', severity: 'low', reason: `Failed login for ${who}`, subject: who });
const brute = (who, n) => ({ id: 'brute-force', severity: 'high', reason: `${n} failed logins for ${who} within 5 min`, subject: who });

test('failed logins and the brute force they add up to are one incident for that user', () => {
  const rows = [row(1, failed('bob')), row(2, failed('bob')), row(3, failed('bob')), row(4, failed('bob')),
    row(5, brute('bob', 5), failed('bob')), row(6, brute('bob', 6), failed('bob'))];

  const [incident, ...others] = buildIncidents(rows);

  assert.deepEqual(others, []);
  assert.deepEqual([incident.riskId, incident.severity, incident.subject, incident.count], ['brute-force', 'high', 'bob', 6]);
  assert.equal(incident.reason, '6 failed logins for bob within 5 min');
  assert.deepEqual(incident.rowIds, rows.map((entry) => entry.id));
  assert.deepEqual([incident.firstAt, incident.lastAt], [rows[0].timestamp, rows[5].timestamp]);
});

test('different users and different risks are separate incidents, most severe first', () => {
  const admin = { id: 'admin-login', severity: 'medium', reason: 'Login in the root realm: amadmin', subject: 'amadmin' };
  const secret = { id: 'environment-change', severity: 'high', reason: 'Secret changed', subject: 'admin.user' };

  const incidents = buildIncidents([row(1, admin), row(2, secret), row(3, admin)]);

  assert.deepEqual(incidents.map((incident) => [incident.riskId, incident.subject, incident.count]), [
    ['environment-change', 'admin.user', 1],
    ['admin-login', 'amadmin', 2]
  ]);
});

test('one or two low risks are not an incident; three are', () => {
  assert.deepEqual(buildIncidents([row(1, failed('amy')), row(2, failed('amy'))]), []);
  assert.equal(buildIncidents([row(1, failed('amy')), row(2, failed('amy')), row(3, failed('amy'))])[0].count, 3);
});

test('a long silence starts a new incident', () => {
  const admin = { id: 'admin-login', severity: 'medium', reason: 'Login in the root realm: amadmin', subject: 'amadmin' };

  const incidents = buildIncidents([row(0, admin), row(60, admin), row(3600, admin)]);

  assert.deepEqual(incidents.map((incident) => incident.count), [1, 2], 'most recent first');
});

test('an incident keeps its key as it grows, whatever order the rows are in', () => {
  const first = row(1, failed('zoe'));
  const more = [row(2, failed('zoe')), row(3, failed('zoe'))];

  const before = buildIncidents([...more, first]);
  const after = buildIncidents([row(4, failed('zoe')), ...more, first]);

  assert.equal(before[0].key, after[0].key);
  assert.equal(after[0].count, 4);
});

test('rows without risks make no incidents', () => {
  assert.deepEqual(buildIncidents([{ id: 1, timestamp: new Date(start).toISOString(), risks: [] }, { id: 2, timestamp: new Date(start).toISOString() }]), []);
});

test('a password spray and brute force from one address are one incident that keeps its severity as it grows', () => {
  const spray = (n, severity) => ({ id: 'password-spray', severity, reason: `Failed logins for ${n} different users`, subject: '203.0.113.9' });
  const flood = { id: 'brute-force', severity: 'high', reason: '10 failed logins from 203.0.113.9', subject: '203.0.113.9' };

  const incidents = buildIncidents([row(1, flood, spray(5, 'high')), row(2, failed('amy'), spray(6, 'low'))]);

  assert.deepEqual(incidents.map((incident) => [incident.riskId, incident.severity, incident.count, incident.reason]),
    [['password-spray', 'high', 2, 'Failed logins for 6 different users']]);
});

test('routine service account logins never become an incident', () => {
  const risk = { id: 'service-login', severity: 'low', reason: 'Service account signed in', subject: 'svc' };
  const rows = [1, 2, 3, 4].map((id) => ({ id, timestamp: `2026-12-24T10:00:0${id}Z`, risks: [risk] }));
  assert.deepEqual(buildIncidents(rows), []);
});
