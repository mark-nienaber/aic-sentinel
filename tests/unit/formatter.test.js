const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const context = vm.createContext({});
vm.runInContext(fs.readFileSync('public/js/utils/formatter.js', 'utf8'), context);
const highlight = (value) => vm.runInContext('syntaxHighlight', context)(value);

test('highlighting a payload changes none of its text', () => {
  const payload = { time: '2026-12-24T05:53:31.004Z', note: 'say "hi": true, 12 <b>&', count: -12.5, ok: false, none: null, list: [1, 'a:2'] };
  const text = highlight(payload).replace(/<\/?span[^>]*>/g, '').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  assert.equal(text, JSON.stringify(payload, null, 2));
});

test('names, strings, numbers and constants are marked, and markup is escaped', () => {
  const html = highlight({ a: '<img src=x>', n: 3, t: true, z: null });
  assert.ok(html.includes('<span class="json-key">"a"</span>: <span class="json-string">"&lt;img src=x&gt;"</span>'));
  assert.ok(html.includes('<span class="json-number">3</span>'));
  assert.ok(html.includes('<span class="json-boolean">true</span>'));
  assert.ok(html.includes('<span class="json-null">null</span>'));
});
