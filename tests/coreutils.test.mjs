// Correctness tests for the COREUTILS text-processing suite:
// full sort / uniq, comm, column, shuf, seq, fmt, pr, tsort, split, csplit,
// od, basename, dirname, numfmt (to/from human), factor, sort+uniq.
// Runs every op through applyOperation exactly as the UI would (named params,
// and params omitted to exercise defaults), asserting against ground truth
// (reference behaviour of the real GNU tools) plus both-way round-trips.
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
async function contains(name, id, input, params, needle) {
  try {
    const got = String(await applyOperation(id, input, params));
    ok(name, got.includes(needle), `missing ${JSON.stringify(needle)} in ${got.slice(0, 200)}`);
  } catch (e) { ok(name, false, 'threw ' + e.message); }
}

// ---- sort -------------------------------------------------------------------
await eq('sort lexical', 'sort_lines', '10\n9\n100\n2', { sortMode: 'lexical' }, '10\n100\n2\n9');
await eq('sort numeric', 'sort_lines', '10\n9\n100\n2', { sortMode: 'numeric' }, '2\n9\n10\n100');
await eq('sort numeric reverse', 'sort_lines', '10\n9\n100\n2', { sortMode: 'numeric', reverse: 'true' }, '100\n10\n9\n2');
await eq('sort default (omitted params)', 'sort_lines', 'b\na\nc', {}, 'a\nb\nc');
await eq('sort -k field numeric', 'sort_lines', 'b 2\na 3\nc 1', { sortMode: 'numeric', sortField: 2 }, 'c 1\nb 2\na 3');
await eq('sort -k field lexical', 'sort_lines', 'x zebra\ny apple\nz mango', { sortField: 2 }, 'y apple\nz mango\nx zebra');
await eq('sort ignore-case', 'sort_lines', 'banana\nApple\ncherry', { sortIgnoreCase: 'true' }, 'Apple\nbanana\ncherry');
await eq('sort version', 'sort_lines', 'v1.9\nv1.10\nv1.2', { sortMode: 'version' }, 'v1.2\nv1.9\nv1.10');
await eq('sort month', 'sort_lines', 'Mar\nJan\nFeb', { sortMode: 'month' }, 'Jan\nFeb\nMar');
await eq('sort unique', 'sort_lines', 'b\na\nb\nc\na', { sortUniqueFlag: 'true' }, 'a\nb\nc');
// random with seed is a reproducible permutation of the same multiset
{
  const inp = 'a\nb\nc\nd\ne\nf';
  const r1 = await applyOperation('sort_lines', inp, { sortMode: 'random', sortSeed: 42 });
  const r2 = await applyOperation('sort_lines', inp, { sortMode: 'random', sortSeed: 42 });
  ok('sort random reproducible', r1 === r2, `r1=${r1} r2=${r2}`);
  ok('sort random is permutation', r1.split('\n').sort().join() === inp.split('\n').sort().join(), r1);
}

// ---- uniq -------------------------------------------------------------------
await eq('uniq adjacent', 'unique_lines', 'a\na\nb\nb\nb\na', {}, 'a\nb\na');
await eq('uniq -c count', 'unique_lines', 'a\na\nb', { uniqCount: 'true' }, '      2 a\n      1 b');
await eq('uniq -d only duplicates', 'unique_lines', 'a\na\nb\nc\nc', { uniqRepeated: 'true' }, 'a\nc');
await eq('uniq -u only unique', 'unique_lines', 'a\na\nb\nc\nc', { uniqUniqueOnly: 'true' }, 'b');
await eq('uniq -i ignore case', 'unique_lines', 'Foo\nfoo\nBAR', { uniqIgnoreCase: 'true' }, 'Foo\nBAR');
await eq('uniq presort', 'unique_lines', 'a\nb\na\nb', { presort: 'true' }, 'a\nb');
await eq('uniq skip-fields', 'unique_lines', 'x apple\ny apple\nz pear', { uniqSkipFields: 1 }, 'x apple\nz pear');

// ---- sort + uniq ------------------------------------------------------------
await eq('sort+uniq', 'sort_uniq_op', 'b\na\nc\na\nb', {}, 'a\nb\nc');

// ---- comm -------------------------------------------------------------------
await eq('comm 3-column', 'comm_op', 'apple\nbanana\ncherry', { input2: 'banana\ncherry\ndate' },
  'apple\n\t\tbanana\n\t\tcherry\n\tdate');
await eq('comm suppress col1+col2 (common only)', 'comm_op', 'apple\nbanana\ncherry',
  { input2: 'banana\ncherry\ndate', commSuppress1: 'true', commSuppress2: 'true' }, 'banana\ncherry');
await eq('comm -3 only-unique', 'comm_op', 'apple\nbanana\ncherry',
  { input2: 'banana\ncherry\ndate', commSuppress3: 'true' }, 'apple\n\tdate');

// ---- column -----------------------------------------------------------------
await eq('column -t align', 'column_op', 'name age\nalice 30\nbob 5', {},
  'name   age\nalice  30\nbob    5');
await eq('column -t custom delim', 'column_op', 'a,bb,c\naaa,b,cc', { colDelimiter: ',' },
  'a    bb  c\naaa  b   cc');

// ---- shuf -------------------------------------------------------------------
{
  const inp = 'one\ntwo\nthree\nfour\nfive';
  const s1 = await applyOperation('shuf_op', inp, { shufSeed: 7 });
  const s2 = await applyOperation('shuf_op', inp, { shufSeed: 7 });
  ok('shuf seed reproducible', s1 === s2, `s1=${s1} s2=${s2}`);
  ok('shuf is permutation', s1.split('\n').sort().join() === inp.split('\n').sort().join(), s1);
  const s3 = await applyOperation('shuf_op', inp, { shufSeed: 7, shufCount: 2 });
  ok('shuf count limits output', s3.split('\n').length === 2, s3);
}

// ---- seq --------------------------------------------------------------------
await eq('seq 1..5', 'seq_op', '', { seqFirst: 1, seqLast: 5 }, '1\n2\n3\n4\n5');
await eq('seq step 2', 'seq_op', '', { seqFirst: 0, seqLast: 10, seqStep: 2 }, '0\n2\n4\n6\n8\n10');
await eq('seq descending', 'seq_op', '', { seqFirst: 5, seqLast: 1, seqStep: -1 }, '5\n4\n3\n2\n1');
await eq('seq custom sep', 'seq_op', '', { seqFirst: 1, seqLast: 3, seqSep: ',' }, '1,2,3');

// ---- fmt --------------------------------------------------------------------
await eq('fmt width 10', 'fmt_op', 'the quick brown fox jumps', { fmtWidth: 10 }, 'the quick\nbrown fox\njumps');
await eq('fmt keeps paragraphs', 'fmt_op', 'a b c\n\nd e f', { fmtWidth: 40 }, 'a b c\n\nd e f');

// ---- pr ---------------------------------------------------------------------
await eq('pr 2 columns with sep', 'pr_op', 'a\nb\nc\nd', { prColumns: 2, prSep: '|' }, 'a|c\nb|d');

// ---- tsort ------------------------------------------------------------------
await eq('tsort linear chain', 'tsort_op', 'a b\nb c\nc d', {}, 'a\nb\nc\nd');
await contains('tsort detects loop', 'tsort_op', 'a b\nb a', {}, 'loop');

// ---- split / csplit ---------------------------------------------------------
await eq('split chunks labelled', 'split_op', 'l1\nl2\nl3\nl4', { splitLines: 2 },
  '==> part 00 <==\nl1\nl2\n==> part 01 <==\nl3\nl4');
await eq('split no label', 'split_op', 'l1\nl2\nl3', { splitLines: 2, splitLabel: 'false' }, 'l1\nl2\nl3');
await eq('csplit on pattern', 'csplit_op', 'intro\n# A\nx\n# B\ny', { csplitPattern: '^# ', csplitLabel: 'false' },
  'intro\n# A\nx\n# B\ny');

// ---- od ---------------------------------------------------------------------
await eq('od hex of AB', 'od_op', 'AB', { odFormat: 'hex' }, '0000000 41 42\n0000002');
await eq('od octal of A', 'od_op', 'A', { odFormat: 'octal' }, '0000000 101\n0000001');

// ---- basename / dirname -----------------------------------------------------
await eq('basename', 'basename_op', '/usr/local/bin', {}, 'bin');
await eq('basename strip suffix', 'basename_op', 'docs/readme.txt', { pathSuffix: '.txt' }, 'readme');
await eq('basename trailing slash', 'basename_op', '/usr/local/', {}, 'local');
await eq('dirname', 'dirname_op', '/usr/local/bin', {}, '/usr/local');
await eq('dirname bare', 'dirname_op', 'file', {}, '.');

// ---- numfmt (both-way) ------------------------------------------------------
await eq('numfmt to human 1024', 'numfmt_to_human', '1024', { numfmtMode: 'iec' }, '1.0K');
await eq('numfmt to human 1M', 'numfmt_to_human', '1048576', { numfmtMode: 'iec' }, '1.0M');
await eq('numfmt to human small', 'numfmt_to_human', '512', { numfmtMode: 'iec' }, '512');
await eq('numfmt from human', 'numfmt_from_human', '1.0K', { numfmtMode: 'iec' }, '1024');
await eq('numfmt from human M', 'numfmt_from_human', '2.0M', { numfmtMode: 'iec' }, '2097152');
await eq('numfmt si', 'numfmt_to_human', '1000', { numfmtMode: 'si' }, '1.0K');
// both-way round-trip over exact multiples
for (const n of ['1024', '2048', '1048576', '512', '1073741824']) {
  const human = await applyOperation('numfmt_to_human', n, { numfmtMode: 'iec' });
  const back = await applyOperation('numfmt_from_human', human, { numfmtMode: 'iec' });
  ok(`numfmt round-trip ${n}`, back === n, `human=${human} back=${back}`);
}

// ---- factor -----------------------------------------------------------------
await eq('factor 360', 'factor_op', '360', {}, '2 2 2 3 3 5');
await eq('factor prime', 'factor_op', '97', {}, '97');
await eq('factor multiple numbers', 'factor_op', '12 7 100', {}, '2 2 3\n7\n2 2 5 5');
await eq('factor 1', 'factor_op', '1', {}, '1');

// ---- edge cases -------------------------------------------------------------
await eq('sort empty', 'sort_lines', '', {}, '');
await eq('uniq empty', 'unique_lines', '', {}, '');
await eq('column empty', 'column_op', '', {}, '');
await eq('comm empty vs empty', 'comm_op', '', { input2: '' }, '');
await eq('shuf single line', 'shuf_op', 'only', { shufSeed: 1 }, 'only');
await eq('sort unicode numeric-ish lexical', 'sort_lines', 'café\napple\nbanana', {}, 'apple\nbanana\ncafé');

console.log(`\ncoreutils.test: ${pass} passed, ${fail} failed`);
if (fails.length) console.log('Failures:\n' + fails.map((f) => '  - ' + f).join('\n'));
await server.close();
process.exit(fail ? 1 : 0);
