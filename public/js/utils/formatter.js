/**
 * Syntax highlight a JSON object for display in HTML
 */
function syntaxHighlight(obj) {
  let json;
  if (typeof obj === 'string') {
    try { json = JSON.stringify(JSON.parse(obj), null, 2); }
    catch { json = obj; }
  } else {
    json = JSON.stringify(obj, null, 2);
  }
  if (!json) return '';
  return json.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"([^"]+)"(?=\s*:)/g, '<span class="json-key">"$1"</span>')
    .replace(/:\s*"([^"]*)"/g, ': <span class="json-string">"$1"</span>')
    .replace(/:\s*(\d+\.?\d*)/g, ': <span class="json-number">$1</span>')
    .replace(/:\s*(true|false)/g, ': <span class="json-boolean">$1</span>')
    .replace(/:\s*(null)/g, ': <span class="json-null">$1</span>');
}

/**
 * Format source badge text
 */
function formatSource(source) {
  if (!source) return '?';
  return source.replace('am-', 'AM ').replace('idm-', 'IDM ').replace('ctsstore', 'CTS').replace('userstore', 'USR');
}

/**
 * Short source name for a log row: am-authentication -> "AM auth"
 */
function shortSource(source) {
  if (!source) return '?';
  if (source === 'environment-access') return 'Environment';
  const [family, ...rest] = source.split('-');
  const part = rest.join(' ').replace('authentication', 'auth');
  const name = ['am', 'idm', 'esv'].includes(family) ? family.toUpperCase() : family.charAt(0).toUpperCase() + family.slice(1);
  return part && part !== 'everything' ? name + ' ' + part : name;
}
