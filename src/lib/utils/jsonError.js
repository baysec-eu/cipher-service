// Readable JSON parse errors: where (line / column) and what (short context).
//
// JSON.parse messages differ between engines and often carry no position
// ('Unexpected token T, "The quick "... is not valid JSON'). This module runs
// a small strict JSON scanner to find the first offending character and turns
// it into: 'line 3, column 7: expected "," or "}" after a property value, near: ..."b": 2 "c"...'

function scanJson(text) {
  let i = 0;
  const n = text.length;
  const fail = (msg, at = i) => { const e = new Error(msg); e.pos = at; throw e; };
  const ws = () => { while (i < n && (text[i] === ' ' || text[i] === '\t' || text[i] === '\n' || text[i] === '\r')) i++; };
  const describe = (c) => (c === undefined ? 'end of input' : `"${c}"`);

  function str() {
    i++; // opening quote
    while (i < n) {
      const c = text[i];
      if (c === '"') { i++; return; }
      if (c === '\\') {
        const e = text[i + 1];
        if (e === 'u') {
          if (!/^[0-9a-fA-F]{4}$/.test(text.slice(i + 2, i + 6))) fail('invalid \\u escape in string', i);
          i += 6; continue;
        }
        if (!'"\\/bfnrt'.includes(e) || e === undefined) fail(`invalid escape "\\${e ?? ''}" in string`, i);
        i += 2; continue;
      }
      if (c.charCodeAt(0) < 0x20) fail('unescaped control character (e.g. a raw line break) inside a string', i);
      i++;
    }
    fail('unterminated string', n);
  }
  function num() {
    const m = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i));
    if (!m || !m[0] || m[0] === '-') fail(`invalid number`, i);
    i += m[0].length;
  }
  function value() {
    ws();
    const c = text[i];
    if (c === '{') return obj();
    if (c === '[') return arr();
    if (c === '"') return str();
    if (c === '-' || (c >= '0' && c <= '9')) return num();
    for (const lit of ['true', 'false', 'null']) {
      if (text.startsWith(lit, i)) { i += lit.length; return; }
    }
    if (c === "'") fail('strings must use double quotes, not single quotes');
    if (c === undefined) fail('unexpected end of input, a value was expected');
    fail(`unexpected ${describe(c)}, a value was expected`);
  }
  function obj() {
    i++; ws();
    if (text[i] === '}') { i++; return; }
    for (;;) {
      ws();
      if (text[i] === '}') fail('trailing comma before "}"');
      if (text[i] !== '"') fail(text[i] === "'" ? 'property names must use double quotes' : `expected a property name in double quotes, got ${describe(text[i])}`);
      str(); ws();
      if (text[i] !== ':') fail(`expected ":" after the property name, got ${describe(text[i])}`);
      i++;
      value(); ws();
      if (text[i] === ',') { i++; continue; }
      if (text[i] === '}') { i++; return; }
      fail(`expected "," or "}" after a property value, got ${describe(text[i])}`);
    }
  }
  function arr() {
    i++; ws();
    if (text[i] === ']') { i++; return; }
    for (;;) {
      ws();
      if (text[i] === ']') fail('trailing comma before "]"');
      value(); ws();
      if (text[i] === ',') { i++; continue; }
      if (text[i] === ']') { i++; return; }
      fail(`expected "," or "]" after an array element, got ${describe(text[i])}`);
    }
  }

  ws();
  if (i >= n) fail('empty input, a JSON value was expected', 0);
  value(); ws();
  if (i < n) fail(`unexpected ${describe(text[i])} after the end of the JSON value`);
  return null;
}

function excerpt(text, pos) {
  const start = Math.max(0, pos - 20);
  const end = Math.min(text.length, pos + 20);
  const show = (s) => s.replace(/\r?\n/g, '\\n').replace(/\t/g, '\\t').replace(/[\u0000-\u001f]/g, c => `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}`);
  return `${start > 0 ? '...' : ''}${show(text.slice(start, pos))} >>${show(text.slice(pos, pos + 1)) || '(end)'}<< ${show(text.slice(pos + 1, end))}${end < text.length ? '...' : ''}`;
}

/** Describe why `text` is not valid JSON, or return '' when it is valid. */
export function jsonErrorDetail(text) {
  const s = String(text ?? '');
  try {
    scanJson(s);
    return '';
  } catch (e) {
    const pos = Math.min(e.pos ?? 0, s.length);
    const before = s.slice(0, pos);
    const line = (before.match(/\n/g) || []).length + 1;
    const column = pos - (before.lastIndexOf('\n') + 1) + 1;
    if (!s.trim()) return e.message;
    return `line ${line}, column ${column}: ${e.message}; near: ${excerpt(s, pos)}`;
  }
}

/** JSON.parse with a readable error: "<prefix>: line L, column C: reason; near: ...". */
export function parseJsonReadable(text, prefix = 'Invalid JSON') {
  try {
    return JSON.parse(text);
  } catch (err) {
    const detail = jsonErrorDetail(text) || err.message;
    throw new Error(`${prefix}: ${detail}`);
  }
}
