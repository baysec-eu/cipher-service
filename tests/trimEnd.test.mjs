// Linear-time trim helpers (src/lib/util/trimEnd.js): identical results to the
// regexes they replace on random strings, no quadratic blow-up on long inner
// runs, and the known freezes (regf REG_SZ, sqlite CREATE statement) stay fast.

import { createServer } from 'vite';
import * as T from '../src/lib/util/trimEnd.js';

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}

// deterministic PRNG
let seed = 0x9e3779b9;
const rnd = () => { seed ^= seed << 13; seed >>>= 0; seed ^= seed >>> 17; seed ^= seed << 5; seed >>>= 0; return seed / 4294967296; };
const ALPHA = ['\0', '\0', ' ', ' ', '\t', '\n', '\r', ' ', ' ', ' ', '﻿', '　', '\v', '\f', '=', '=', '0', '0', 'a', 'B', '9', '/', '.', '.', ',', ';', '-', '\\', '"', "'", ')', '!', ':', 'x', '|', '#'];
const randStr = () => { const n = Math.floor(rnd() * 24); let s = ''; for (let i = 0; i < n; i++) s += ALPHA[Math.floor(rnd() * ALPHA.length)]; return s; };
const strs = ['', '\0', ' ', '\n', '=', '=a=', ' \n ', '\n\n  x', 'a  \n\n  b'];
for (let i = 0; i < 2000; i++) strs.push(randStr());

const cases = [
  ['trimEndNul', (s) => T.trimEndNul(s), (s) => s.replace(/\0+$/, '')],
  ['trimEndWhitespace', (s) => T.trimEndWhitespace(s), (s) => s.replace(/\s+$/, '')],
  ['trimEndNulOrSpace', (s) => T.trimEndNulOrSpace(s), (s) => s.replace(/[\0 ]+$/, '')],
  ['trimEndNulOrWhitespace', (s) => T.trimEndNulOrWhitespace(s), (s) => s.replace(/[\0\s]+$/, '')],
  ['trimEndChars [\\s.,;]', (s) => T.trimEndChars(s, (c) => c === 46 || c === 44 || c === 59 || T.isWhitespaceCode(c)), (s) => s.replace(/[\s.,;]+$/, '')],
  ['trimEndChars [\\d.]', (s) => T.trimEndChars(s, (c) => c === 46 || (c >= 48 && c <= 57)), (s) => s.replace(/[\d.]+$/, '')],
  ['trimEndSet =', (s) => T.trimEndSet(s, '='), (s) => s.replace(/=+$/, '')],
  ['trimEndSet 0', (s) => T.trimEndSet(s, '0'), (s) => s.replace(/0+$/, '')],
  ['trimEndSet \\n', (s) => T.trimEndSet(s, '\n'), (s) => s.replace(/\n+$/, '')],
  ['trimEndSet quotes', (s) => T.trimEndSet(s, '"\'),;'), (s) => s.replace(/["'),;]+$/, '')],
  ['trimEndSet .,;:!?', (s) => T.trimEndSet(s, '.,;:!?'), (s) => s.replace(/[.,;:!?]+$/, '')],
  ['trimSet space/tab', (s) => T.trimSet(s, ' \t'), (s) => s.replace(/^[ \t]+|[ \t]+$/g, '')],
  ['trimSet -', (s) => T.trimSet(s, '-'), (s) => s.replace(/^-+|-+$/g, '')],
  ['trimEndEqualsPadding', (s) => T.trimEndEqualsPadding(s), (s) => s.replace(/=+\s*$/, '')],
  ['trimEndEachLine', (s) => T.trimEndEachLine(s), (s) => s.replace(/[ \t]+$/gm, '')],
  ['trimLineEdgesWhitespace', (s) => T.trimLineEdgesWhitespace(s), (s) => s.replace(/^\s+|\s+$/gm, '')],
  ['trimLeadingBlankLinesAndEnd', (s) => T.trimLeadingBlankLinesAndEnd(s), (s) => s.replace(/^\s*\n|\s+$/g, '')],
  ['trimEndDotAlnum', (s) => T.trimEndDotAlnum(s), (s) => s.replace(/(\.[A-Za-z0-9])+$/, '')],
];
for (const [name, fast, orig] of cases) {
  let bad = null;
  for (const s of strs) { const a = fast(s), b = orig(s); if (a !== b) { bad = { s, a, b }; break; } }
  check(`${name}: identical to the regex on ${strs.length} strings`, !bad, bad && JSON.stringify(bad));
}

// timing: a long run that does not reach the end of the string
const N = 300000;
const timed = (name, fn, input) => {
  const t0 = performance.now(); const out = fn(input); const ms = performance.now() - t0;
  check(`${name}: ${N} char inner run under 50 ms (${ms.toFixed(1)} ms)`, ms < 50 && typeof out === 'string', ms);
};
const nulIn = 'A' + '\0'.repeat(N) + 'B', wsIn = 'A' + ' '.repeat(N) + 'B', eqIn = 'A' + '='.repeat(N) + 'B', nlIn = 'A' + '\n'.repeat(N) + 'B';
timed('trimEndNul', T.trimEndNul, nulIn);
timed('trimEndWhitespace', T.trimEndWhitespace, wsIn);
timed('trimEndNulOrSpace', T.trimEndNulOrSpace, nulIn);
timed('trimEndNulOrSpace (spaces)', T.trimEndNulOrSpace, wsIn);
timed('trimEndNulOrWhitespace', T.trimEndNulOrWhitespace, wsIn);
timed('trimEndChars', (s) => T.trimEndChars(s, (c) => c === 0), nulIn);
timed('trimEndSet', (s) => T.trimEndSet(s, '='), eqIn);
timed('trimSet', (s) => T.trimSet(s, '\n'), nlIn);
timed('trimEndEqualsPadding', T.trimEndEqualsPadding, eqIn);
timed('trimEndEachLine', T.trimEndEachLine, wsIn);
timed('trimEndEachLine (many lines)', T.trimEndEachLine, ('a  \n').repeat(N / 4));
timed('trimLineEdgesWhitespace', T.trimLineEdgesWhitespace, wsIn);
timed('trimLineEdgesWhitespace (newline run)', T.trimLineEdgesWhitespace, nlIn);
timed('trimLineEdgesWhitespace (mixed)', T.trimLineEdgesWhitespace, 'A' + ' \n'.repeat(N / 2) + 'B');
timed('trimLeadingBlankLinesAndEnd', T.trimLeadingBlankLinesAndEnd, wsIn);
timed('trimEndDotAlnum', T.trimEndDotAlnum, 'x' + '.a'.repeat(N / 2) + '!');

// regression: the known freezes, through the real modules
const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
try {
  const R = await server.ssrLoadModule('./src/lib/artifacts/regf.js');
  const Q = await server.ssrLoadModule('./src/lib/artifacts/sqlite.js');
  const utf16 = (s) => { const b = new Uint8Array(s.length * 2); for (let i = 0; i < s.length; i++) { b[2 * i] = s.charCodeAt(i) & 255; b[2 * i + 1] = s.charCodeAt(i) >> 8; } return b; };
  {
    const data = utf16('A' + '\0'.repeat(80000) + 'B');
    const t0 = performance.now();
    const out = R.renderValueData({ type: 1, data, notes: [] });
    const ms = performance.now() - t0;
    check(`regf REG_SZ "A"+80000 NUL+"B" renders under 200 ms (${ms.toFixed(1)} ms)`, ms < 200 && typeof out === 'string' && out.includes('after the terminator'), ms + ' ' + String(out).slice(0, 80));
  }
  {
    const sql = 'CREATE TABLE t(a' + ' '.repeat(60000) + ', b)';
    const t0 = performance.now();
    const out = Q.indentSql(sql);
    const ms = performance.now() - t0;
    check(`sqlite indentSql with a 60000 space run under 200 ms (${ms.toFixed(1)} ms)`, ms < 200 && out === '    ' + sql, ms);
    check('sqlite indentSql still trims trailing blanks per line', Q.indentSql('a  \nb\t ') === '    a\n    b');
  }
} finally {
  console.log(`\ntrimEnd.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
