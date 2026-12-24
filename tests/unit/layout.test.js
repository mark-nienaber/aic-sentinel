const test = require('node:test');
const assert = require('node:assert/strict');
const { clampPanelWidth, buildRailMarks, shortLogger } = require('../../public/js/utils/layout');

test('a panel keeps the width asked for when both panes fit', () => {
  assert.equal(clampPanelWidth(520, 1400), 520);
});

test('a panel never squeezes the log list below a usable width', () => {
  assert.equal(clampPanelWidth(1300, 1400), 980);
});

test('a panel never shrinks below a usable width', () => {
  assert.equal(clampPanelWidth(100, 1400), 360);
});

test('a panel takes the whole workspace when two panes cannot fit', () => {
  assert.equal(clampPanelWidth(520, 700), 700);
});

test('a panel has a sane width before the workspace has been measured', () => {
  assert.equal(clampPanelWidth(NaN, 0), 360);
  assert.equal(clampPanelWidth(NaN, 1400), 360);
});

test('the rail marks flagged and AI agent rows at their place in the list', () => {
  const rows = Array.from({ length: 10 }, (_, index) => ({ id: index + 1 }));
  rows[0].risks = [{ id: 'brute-force', severity: 'high' }];
  rows[5].actor = { kind: 'ai-agent', name: 'ClaudeBot' };
  rows[9].risks = [{ id: 'failed-login', severity: 'low' }];
  assert.deepEqual(buildRailMarks(rows, 10), [
    { top: 0, kind: 'high', id: 1, count: 1 },
    { top: 50, kind: 'ai', id: 6, count: 1 },
    { top: 90, kind: 'low', id: 10, count: 1 }
  ]);
});

test('rows sharing a band become one mark showing the most severe', () => {
  const rows = [
    { id: 1, risks: [{ severity: 'low' }] },
    { id: 2, risks: [{ severity: 'high' }], actor: { kind: 'ai-agent' } },
    { id: 3 },
    { id: 4, actor: { kind: 'automation' } }
  ];
  assert.deepEqual(buildRailMarks(rows, 1), [{ top: 0, kind: 'high', id: 2, count: 2 }]);
});

test('an empty list has no rail marks', () => {
  assert.deepEqual(buildRailMarks([]), []);
});

test('Java logger names are shortened to their class', () => {
  assert.equal(shortLogger('org.forgerock.openam.auth.nodes.DataStoreDecisionNode'), 'o.f.o.a.n.DataStoreDecisionNode');
});

test('event names and empty loggers are left alone', () => {
  assert.equal(shortLogger('AM-TREE-LOGIN-COMPLETED'), 'AM-TREE-LOGIN-COMPLETED');
  assert.equal(shortLogger('scripts.AUTHENTICATION_TREE_DECISION_NODE.6b3c (my script)'), 'scripts.AUTHENTICATION_TREE_DECISION_NODE.6b3c (my script)');
  assert.equal(shortLogger(''), '');
  assert.equal(shortLogger(undefined), '');
});

test('rows are drawn one batch more at a time, never past the end', () => {
  const { nextRenderLimit } = require('../../public/js/utils/layout');
  assert.equal(nextRenderLimit(300, 5000), 600);
  assert.equal(nextRenderLimit(4900, 5000), 5000);
  assert.equal(nextRenderLimit(300, 120), 300);
});
