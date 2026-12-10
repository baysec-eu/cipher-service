// Correctness tests for the QUERY / EXTRACT area (JSONPath, JSONata/jq, XPath,
// CSS selector, JSON keys/values). Runs ops through applyOperation exactly as
// the UI would (named params, and params omitted to exercise defaults) and
// asserts against the classic Goessner store example and independent reference
// computation. Query/extract ops are one-way by nature (no inverse).
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
function ok(name, cond, detail = '') {
  if (cond) { pass++; }
  else { fail++; fails.push(`${name}${detail ? ' :: ' + detail : ''}`); console.log(`FAIL  ${name}${detail ? ' :: ' + detail : ''}`); }
}
async function eq(name, id, input, params, expected) {
  try {
    const got = await applyOperation(id, input, params);
    ok(name, got === expected, `got=${JSON.stringify(String(got)).slice(0, 160)} want=${JSON.stringify(expected).slice(0, 160)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}
async function jsonEq(name, id, input, params, expectedValue) {
  try {
    const got = await applyOperation(id, input, params);
    const parsed = JSON.parse(got);
    ok(name, JSON.stringify(parsed) === JSON.stringify(expectedValue),
      `got=${JSON.stringify(parsed).slice(0, 160)} want=${JSON.stringify(expectedValue).slice(0, 160)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}
async function startsWith(name, id, input, params, prefix) {
  try {
    const got = String(await applyOperation(id, input, params));
    ok(name, got.startsWith(prefix), `got=${got.slice(0, 120)} wantPrefix=${prefix}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}

// ---------------------------------------------------------------------------
// Classic Goessner JSONPath "store" example
// ---------------------------------------------------------------------------
const store = JSON.stringify({
  store: {
    book: [
      { category: 'reference', author: 'Nigel Rees', title: 'Sayings of the Century', price: 8.95 },
      { category: 'fiction', author: 'Evelyn Waugh', title: 'Sword of Honour', price: 12.99 },
      { category: 'fiction', author: 'Herman Melville', title: 'Moby Dick', isbn: '0-553-21311-3', price: 8.99 },
      { category: 'fiction', author: 'J. R. R. Tolkien', title: 'The Lord of the Rings', isbn: '0-395-19395-8', price: 22.99 }
    ],
    bicycle: { color: 'red', price: 19.95 }
  }
});

// --- jsonpath_query ---
await jsonEq('jsonpath authors', 'jsonpath_query', store, { jsonPath: '$.store.book[*].author' },
  ['Nigel Rees', 'Evelyn Waugh', 'Herman Melville', 'J. R. R. Tolkien']);
await jsonEq('jsonpath all authors (recursive)', 'jsonpath_query', store, { jsonPath: '$..author' },
  ['Nigel Rees', 'Evelyn Waugh', 'Herman Melville', 'J. R. R. Tolkien']);
await jsonEq('jsonpath all prices (recursive)', 'jsonpath_query', store, { jsonPath: '$..price' },
  [8.95, 12.99, 8.99, 22.99, 19.95]);
await jsonEq('jsonpath filter price<10 titles', 'jsonpath_query', store, { jsonPath: '$.store.book[?(@.price<10)].title' },
  ['Sayings of the Century', 'Moby Dick']);
await jsonEq('jsonpath last book', 'jsonpath_query', store, { jsonPath: '$..book[-1:].title' },
  ['The Lord of the Rings']);
await jsonEq('jsonpath books with isbn', 'jsonpath_query', store, { jsonPath: '$..book[?(@.isbn)].author' },
  ['Herman Melville', 'J. R. R. Tolkien']);
// defaults: omitting jsonPath uses $ (whole document)
await startsWith('jsonpath default root', 'jsonpath_query', '{"a":1}', {}, '[');
// never throws on bad input / bad query
await startsWith('jsonpath bad json', 'jsonpath_query', '{bad json', { jsonPath: '$.a' }, 'Error:');

// --- jq_query (JSONata) ---
await eq('jq sum prices', 'jq_query', store, { jqExpr: '$sum(store.book.price)' }, String(8.95 + 12.99 + 8.99 + 22.99));
await eq('jq count books', 'jq_query', store, { jqExpr: '$count(store.book)' }, '4');
await eq('jq max price', 'jq_query', store, { jqExpr: '$max(store.book.price)' }, '22.99');
await jsonEq('jq map titles', 'jq_query', store, { jqExpr: 'store.book.title' },
  ['Sayings of the Century', 'Sword of Honour', 'Moby Dick', 'The Lord of the Rings']);
await jsonEq('jq filter then field', 'jq_query', store, { jqExpr: 'store.book[price < 10].title' },
  ['Sayings of the Century', 'Moby Dick']);
await eq('jq single filtered value', 'jq_query', store, { jqExpr: 'store.book[category="reference"].author' }, 'Nigel Rees');
// lenient: operate on a raw (non-JSON) string
await eq('jq on raw string', 'jq_query', 'hello world', { jqExpr: '$uppercase($)' }, 'HELLO WORLD');
// never throws on bad expression
await startsWith('jq bad expr', 'jq_query', store, { jqExpr: '$$$(' }, 'Error:');
await startsWith('jq empty expr', 'jq_query', store, {}, 'Error:');

// --- json_keys / json_values ---
await jsonEq('json_keys object', 'json_keys', '{"a":1,"b":2,"c":3}', {}, ['a', 'b', 'c']);
await jsonEq('json_keys array indices', 'json_keys', '[10,20,30]', {}, [0, 1, 2]);
await jsonEq('json_values object', 'json_values', '{"a":1,"b":2}', {}, [1, 2]);
await startsWith('json_keys bad', 'json_keys', 'not json', {}, 'Error:');
await startsWith('json_keys scalar', 'json_keys', '42', {}, 'Error:');

// ---------------------------------------------------------------------------
// XPath subset
// ---------------------------------------------------------------------------
const xml = `<?xml version="1.0"?>
<store>
  <book category="reference"><author>Nigel Rees</author><title>Sayings of the Century</title><price>8.95</price></book>
  <book category="fiction"><author>Evelyn Waugh</author><title>Sword of Honour</title><price>12.99</price></book>
  <book category="fiction"><author>Herman Melville</author><title>Moby Dick</title><price>8.99</price></book>
  <bicycle color="red"><price>19.95</price></bicycle>
</store>`;

await eq('xpath //author', 'xpath_query', xml, { xpath: '//author' },
  'Nigel Rees\nEvelyn Waugh\nHerman Melville');
await eq('xpath absolute first book title', 'xpath_query', xml, { xpath: '/store/book[1]/title' },
  'Sayings of the Century');
await eq('xpath attribute predicate', 'xpath_query', xml, { xpath: '//book[@category="fiction"]/author' },
  'Evelyn Waugh\nHerman Melville');
await eq('xpath attribute selection @category', 'xpath_query', xml, { xpath: '//book/@category' },
  'reference\nfiction\nfiction');
await eq('xpath last() predicate', 'xpath_query', xml, { xpath: '//book[last()]/title' }, 'Moby Dick');
await eq('xpath text() selection', 'xpath_query', xml, { xpath: '//bicycle/price/text()' }, '19.95');
await eq('xpath wildcard child', 'xpath_query', xml, { xpath: '/store/bicycle/@color' }, 'red');
await eq('xpath child text predicate', 'xpath_query', xml, { xpath: '//book[author="Herman Melville"]/price' }, '8.99');
await eq('xpath no match', 'xpath_query', xml, { xpath: '//nonexistent' }, '');
await startsWith('xpath empty expr', 'xpath_query', xml, { xpath: '' }, 'Error:');
await startsWith('xpath empty default', 'xpath_query', xml, {}, 'Error:');
// malformed XML does not throw (tolerant parser)
await eq('xpath tolerant unclosed', 'xpath_query', '<a><b>x</a>', { xpath: '//b' }, 'x');

// ---------------------------------------------------------------------------
// CSS selector subset
// ---------------------------------------------------------------------------
const html = `<html><body>
  <div class="post" id="p1"><h2>Title A</h2><a href="/a" class="link">Link A</a></div>
  <div class="post featured"><h2>Title B</h2><a href="/b" class="link ext" data-id="7">Link B</a></div>
  <ul><li>one</li><li>two</li></ul>
  <script>var x = 1 < 2 && 3 > 1;</script>
</body></html>`;

await eq('css descendant tag', 'css_select', html, { cssSelector: '.post h2', cssExtract: 'text' },
  'Title A\nTitle B');
await eq('css tag.class', 'css_select', html, { cssSelector: 'a.link', cssExtract: 'text' },
  'Link A\nLink B');
await eq('css id descendant', 'css_select', html, { cssSelector: '#p1 a', cssExtract: 'text' }, 'Link A');
await eq('css child combinator', 'css_select', html, { cssSelector: 'ul > li', cssExtract: 'text' }, 'one\ntwo');
await eq('css attr prefix', 'css_select', html, { cssSelector: '[href^="/b"]', cssExtract: 'text' }, 'Link B');
await eq('css attr exact', 'css_select', html, { cssSelector: '[data-id="7"]', cssExtract: 'text' }, 'Link B');
await eq('css multi class', 'css_select', html, { cssSelector: 'a.link.ext', cssExtract: 'text' }, 'Link B');
await eq('css group', 'css_select', html, { cssSelector: 'h2, li', cssExtract: 'text' },
  'Title A\nTitle B\none\ntwo');
await eq('css outerHtml', 'css_select', html, { cssSelector: '#p1 a', cssExtract: 'outerHtml' },
  '<a href="/a" class="link">Link A</a>');
await eq('css innerHtml default extract', 'css_select', html, { cssSelector: 'li' },
  'one\ntwo'); // cssExtract default 'text'
await eq('css no match', 'css_select', html, { cssSelector: '.nope' }, '');
await startsWith('css empty selector', 'css_select', html, { cssSelector: '' }, 'Error:');
// script raw-text is not parsed as markup (the 1<2 must not break the tree)
await eq('css after script tag intact', 'css_select', html, { cssSelector: '.featured h2', cssExtract: 'text' }, 'Title B');

// ---------------------------------------------------------------------------
console.log(`\nquery.test: ${pass} passed, ${fail} failed`);
if (fail) { console.log('FAILURES:\n' + fails.join('\n')); }
await server.close();
process.exit(fail ? 1 : 0);
