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
  // One pass over whole tokens, so nothing inside a string is taken for a number or a name.
  return json.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/("(?:[^"\\]|\\.)*")(\s*:)?|\b(true|false|null)\b|-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/g, (token, string, colon, constant) => {
      if (string) return `<span class="json-${colon ? 'key' : 'string'}">${string}</span>${colon || ''}`;
      const kind = !constant ? 'number' : constant === 'null' ? 'null' : 'boolean';
      return `<span class="json-${kind}">${token}</span>`;
    });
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
