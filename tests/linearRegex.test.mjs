// Linear rewrites of two backtracking regexes give the same results:
//   jsMinifier.js  .replace(/\s*([+\-*/%=<>!&|,;:?{}()\[\]])\s*/g, '$1')
//   textOps.js     expression.match(/\{?\s*print\s+(.*?)\s*\}?$/)  (awk)
// Reference = the old regex, copied here. Plus long-whitespace timing cases.
//
// Run: node tests/linearRegex.test.mjs

import { stripOperatorWhitespace, jsMinify } from '../src/lib/dataformat/jsMinifier.js';
import { awkPrintArgs, awk } from '../src/lib/utils/textOps.js';

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}

const OLD_MIN = /\s*([+\-*/%=<>!&|,;:?{}()\[\]])\s*/g;
const OLD_AWK = /\{?\s*print\s+(.*?)\s*\}?$/;
const oldMin = (s) => s.replace(OLD_MIN, '$1');
const oldAwk = (s) => { const m = s.match(OLD_AWK); return m ? m[1] : null; };

// Seeded PRNG so a failure reproduces.
let seed = 0x2545f491;
const rnd = (n) => { seed ^= seed << 13; seed ^= seed >>> 17; seed ^= seed << 5; return ((seed >>> 0) % n); };
const PIECES = [' ', '  ', '\t', '\n', '\r\n', ' ', ' ', '{', '}', '(', ')', '[', ']', '+', '-', '*', '/', '%', '=', '<', '>', '!', '&', '|', ',', ';', ':', '?',
  'a', 'b', 'x', '$1', '$0', 'NR', 'print', 'print', 'print ', '{print ', 'pr', 'int', '"', "'", '0', '9'];
const randomString = () => { let s = ''; const n = rnd(40); for (let i = 0; i < n; i++) s += PIECES[rnd(PIECES.length)]; return s; };

let minDiff = 0, awkDiff = 0, awkHits = 0;
for (let i = 0; i < 2000; i++) {
  const s = randomString();
  const a = oldMin(s), b = stripOperatorWhitespace(s);
  if (a !== b) { minDiff++; if (minDiff <= 3) console.log('minify diff', JSON.stringify(s), JSON.stringify(a), JSON.stringify(b)); }
  const c = oldAwk(s), d = awkPrintArgs(s);
  if (c !== null) awkHits++;
  if (c !== d) { awkDiff++; if (awkDiff <= 3) console.log('awk diff', JSON.stringify(s), JSON.stringify(c), JSON.stringify(d)); }
}
check('minifier operator step: 2000 random strings identical to the old regex', minDiff === 0, minDiff);
check('awk print parse: 2000 random strings identical to the old regex', awkDiff === 0, awkDiff);
check('awk random set exercises both outcomes', awkHits > 100 && awkHits < 1900, awkHits);

// Fixed cases.
for (const s of ['{print $1, $3}', 'print $0', '{ print $2 }', '{print}', 'print   }', 'print\n$1', '{print $1\n}', 'x print $1\nprint $2', 'printprint $1', '{print $1}}', '']) {
  check(`awk parse ${JSON.stringify(s)}`, oldAwk(s) === awkPrintArgs(s), `${oldAwk(s)} vs ${awkPrintArgs(s)}`);
}
check('awk op unchanged', awk('a b c\nd e f', '{print $3, $1}') === 'c a\nf d');
check('jsMinify basic', jsMinify('function f ( a , b ) {\n  return a + b ;\n}') === 'function f(a,b){return a+b}', jsMinify('function f ( a , b ) {\n  return a + b ;\n}'));

// Long whitespace: linear time.
const time = (fn) => { const t = performance.now(); const r = fn(); return [r, performance.now() - t]; };
const sp = ' '.repeat(300000);
for (const [name, s] of [['300000 spaces', sp], ['300000 spaces + operator', sp + '+'], ['operator + 300000 spaces + x', '=' + sp + 'x']]) {
  const [r1, t1] = time(() => stripOperatorWhitespace(s));
  check(`minifier step ${name}: < 1 s`, t1 < 1000, `${t1.toFixed(0)} ms`);
  check(`minifier step ${name}: result`, r1 === (s.includes('+') ? '+' : s.startsWith('=') ? '=x' : s), r1.length);
  const [, t2] = time(() => jsMinify(s));
  check(`jsMinify ${name}: < 1 s`, t2 < 1000, `${t2.toFixed(0)} ms`);
}
// (the old regex is not run on these: it takes minutes on them)
for (const [name, s, want] of [['print + 300000 spaces + x + newline', 'print' + sp + 'x\n', 'x'], ['300000 spaces', sp, null],
  ['print $1 + 300000 spaces + }', 'print $1' + sp + '}', '$1'], ['50000 x "print " + newline + z', 'print '.repeat(50000) + '\nz', 'z']]) {
  const [r, t] = time(() => awkPrintArgs(s));
  check(`awk parse ${name}: < 1 s`, t < 1000, `${t.toFixed(0)} ms`);
  check(`awk parse ${name}: result`, r === want, r);
}
for (const s of ['print' + ' '.repeat(2000) + 'x\n', ' '.repeat(2000), 'print $1' + ' '.repeat(2000) + '}', 'print '.repeat(300) + '\nz']) {
  check(`awk parse ${s.length}-char shape: same as old`, awkPrintArgs(s) === oldAwk(s));
}

console.log(`linearRegex.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
