/**
 * Layout helpers for the workspace: panel sizes and the risk rail.
 */

const PANEL_MIN_WIDTH = 360;      // narrowest useful trace panel
const LIST_MIN_WIDTH = 420;       // narrowest useful log list beside it
const SIDE_BY_SIDE_MIN_WIDTH = PANEL_MIN_WIDTH + LIST_MIN_WIDTH;

/**
 * Width for a side panel inside `total` pixels, leaving the list usable.
 * Returns `total` when there is no room for both: the panel takes it all.
 */
function clampPanelWidth(wanted, total) {
  if (!(total > 0)) return PANEL_MIN_WIDTH;
  if (total < SIDE_BY_SIDE_MIN_WIDTH) return total;
  const width = Number.isFinite(wanted) ? wanted : PANEL_MIN_WIDTH;
  return Math.round(Math.min(Math.max(width, PANEL_MIN_WIDTH), total - LIST_MIN_WIDTH));
}

const RAIL_ORDER = { high: 0, medium: 1, low: 2, ai: 3 };

/**
 * Where the rows worth a look sit in the list, for the rail beside it.
 * Rows are bucketed into `slots` equal bands; each band keeps its most
 * severe row. Returns [{ top (percent), kind, id, count }].
 */
function buildRailMarks(rows, slots = 100) {
  const total = rows.length;
  if (total === 0) return [];
  const bands = new Map();
  rows.forEach((row, index) => {
    const severity = row.risks && row.risks.length > 0 ? row.risks[0].severity : '';
    const kind = severity || (row.actor && row.actor.kind === 'ai-agent' ? 'ai' : '');
    if (!(kind in RAIL_ORDER)) return;
    const slot = Math.min(Math.floor((index / total) * slots), slots - 1);
    const band = bands.get(slot);
    if (!band) {
      bands.set(slot, { top: (slot / slots) * 100, kind, id: row.id, count: 1 });
    } else {
      band.count += 1;
      if (RAIL_ORDER[kind] < RAIL_ORDER[band.kind]) { band.kind = kind; band.id = row.id; }
    }
  });
  return [...bands.values()];
}

/**
 * Shorten a Java logger name the way logback does, keeping the class:
 * org.forgerock.openam.auth.Foo -> o.f.o.a.Foo. Other names are unchanged.
 */
function shortLogger(name) {
  if (!name || !/^[\w$]+(\.[\w$]+)+$/.test(name)) return name || '';
  const parts = name.split('.');
  return parts.map((part, index) => (index === parts.length - 1 ? part : part[0])).join('.');
}

/**
 * How many rows to draw after the next batch: one batch more, never more
 * than there are.
 */
function nextRenderLimit(current, total, batch = 300) {
  return Math.min(Math.max(current, 0) + batch, Math.max(total, batch));
}

if (typeof module !== 'undefined') {
  module.exports = { clampPanelWidth, buildRailMarks, shortLogger, nextRenderLimit, PANEL_MIN_WIDTH, LIST_MIN_WIDTH };
}
