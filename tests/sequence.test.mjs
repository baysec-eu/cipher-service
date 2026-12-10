// Correctness tests for the SEQUENCE ENGINE: loops / sub-sequences, the
// recipe-as-code round-trip, CLI interop and recipe<->graph conversion.
//
// Loader mirrors test-operations.mjs (Vite SSR + webcrypto polyfills).
// Run with: node tests/sequence.test.mjs

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const lib = await server.ssrLoadModule('./src/lib/index.js');
const recipesMod = await server.ssrLoadModule('./src/lib/recipes.js');
const circuit = await server.ssrLoadModule('./src/lib/circuit.js');

const { applyOperation, chainOperations, operations, MAX_LOOP_ITERATIONS } = lib;
const {
  recipeToCode, codeToRecipe, flattenRecipe, recipeToGraph, graphToRecipe,
  validateRecipeSteps, convertToCliRecipe, convertFromCliRecipe
} = recipesMod;
const { executeGraph, resultToString } = circuit;

const opsMap = new Map(operations.map(o => [o.id, o]));

let pass = 0;
let fail = 0;
const failures = [];

function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' :: ' + detail : ''}`); console.log(`  FAIL  ${name}${detail ? ' :: ' + detail : ''}`); }
}
function eq(name, actual, expected) {
  ok(name, actual === expected, `got ${JSON.stringify(actual)} expected ${JSON.stringify(expected)}`);
}
async function throws(name, fn, matcher) {
  try { await fn(); ok(name, false, 'did not throw'); }
  catch (e) { ok(name, matcher ? matcher.test(e.message) : true, `message: ${e.message}`); }
}

console.log('\n=== Sequence engine tests ===\n');

// 1. Backward compatibility: a flat recipe runs EXACTLY like a manual reduce.
{
  const flat = [
    { id: 'base64_encode', params: {} },
    { id: 'hex_encode', params: {} }
  ];
  const input = 'Hello, Baysec! 123';
  let manual = input;
  for (const s of flat) manual = await applyOperation(s.id, manual, s.params);
  const chained = await chainOperations(input, flat);
  eq('flat recipe == manual applyOperation reduce', chained, manual);
  // And an empty recipe is a pass-through.
  eq('empty recipe passthrough', await chainOperations(input, []), input);
}

// 2. A 9x repeat loop equals the unrolled 9-step chain.
{
  const input = 'loop-me';
  const loopRecipe = [
    { kind: 'loop', mode: 'repeat', times: 9, steps: [ { id: 'base64_encode' } ] }
  ];
  const unrolled = Array.from({ length: 9 }, () => ({ id: 'base64_encode' }));
  eq('9x loop == unrolled 9-step chain',
    await chainOperations(input, loopRecipe),
    await chainOperations(input, unrolled));
}

// 3. Nested loops: 2x [ 3x [op] ] == 6x op.
{
  const input = 'nested';
  const nested = [
    { kind: 'loop', mode: 'repeat', times: 2, steps: [
      { kind: 'loop', mode: 'repeat', times: 3, steps: [ { id: 'base64_encode' } ] }
    ] }
  ];
  const flat6 = Array.from({ length: 6 }, () => ({ id: 'base64_encode' }));
  eq('nested loop 2x[3x] == 6x flat',
    await chainOperations(input, nested),
    await chainOperations(input, flat6));
}

// 4. forEach over 3 lines maps the sub-sequence and joins.
{
  const input = 'a\nb\nc';
  const feRecipe = [
    { kind: 'loop', mode: 'forEach', delimiter: '\n', join: '\n', steps: [ { id: 'base64_encode' } ] }
  ];
  const want = (await Promise.all(['a', 'b', 'c'].map(x => applyOperation('base64_encode', x, {})))).join('\n');
  eq('forEach over 3 lines maps + joins', await chainOperations(input, feRecipe), want);

  // forEach with a custom delimiter and default join == delimiter.
  const csv = 'a,b,c';
  const feCsv = [ { kind: 'loop', mode: 'forEach', delimiter: ',', steps: [ { id: 'base64_encode' } ] } ];
  const wantCsv = (await Promise.all(['a', 'b', 'c'].map(x => applyOperation('base64_encode', x, {})))).join(',');
  eq('forEach custom delimiter joins with same delimiter', await chainOperations(csv, feCsv), wantCsv);
}

// 5. Iteration cap throws cleanly (never hangs).
{
  const runaway = [ { kind: 'loop', mode: 'repeat', times: MAX_LOOP_ITERATIONS + 1, steps: [ { id: 'rot13' } ] } ];
  // Assert the behaviour (throws, names the cap), not the exact sentence.
  const capNum = String(MAX_LOOP_ITERATIONS);
  const capRe = new RegExp(`(cap|limit)[\\s\\S]*(${capNum}|${Number(capNum).toLocaleString('en-US').replace(/,/g, '[,.\\s]?')})|(${capNum}|${Number(capNum).toLocaleString('en-US').replace(/,/g, '[,.\\s]?')})[\\s\\S]*(cap|limit)`, 'i');
  await throws('iteration cap throws', () => chainOperations('x', runaway), capRe);
}

// 6. Serialize a recipe-with-loop -> parse -> identical structure + execution.
{
  const recipe = [
    { id: 'reverse_string', params: {} },
    { kind: 'loop', mode: 'repeat', times: 3, steps: [
      { id: 'base64_encode' },
      { kind: 'loop', mode: 'forEach', delimiter: '', join: '', steps: [ { id: 'rot13' } ] }
    ] }
  ];
  const code = recipeToCode(recipe);
  const parsed = codeToRecipe(code, opsMap);
  // Re-serialising the parsed recipe yields the same code (stable structure).
  eq('recipe-with-loop code round-trip is stable', recipeToCode(parsed), code);
  // And it executes identically.
  const input = 'Roundtrip-0123';
  eq('recipe-with-loop executes identically after round-trip',
    await chainOperations(input, parsed),
    await chainOperations(input, recipe));
  ok('validateRecipeSteps accepts the loop recipe', validateRecipeSteps(recipe).valid);
}

// 6b. Malformed code is rejected with a clear error (never crashes).
{
  await throws('codeToRecipe rejects invalid JSON', () => { codeToRecipe('{not json'); }, /JSON/i);
  await throws('codeToRecipe rejects a step without id', () => { codeToRecipe('[{"foo":1}]'); }, /id|loop/i);
  await throws('codeToRecipe rejects a repeat loop without times',
    () => { codeToRecipe('[{"kind":"loop","mode":"repeat","steps":[]}]'); }, /times/i);
}

// 7. CLI-format round-trip (incl. loops).
{
  const recipe = {
    metadata: { name: 'cli demo', description: '' },
    steps: [
      { id: 'base64_encode', params: {} },
      { kind: 'loop', mode: 'repeat', times: 4, steps: [ { id: 'rot13' } ] },
      { kind: 'loop', mode: 'forEach', delimiter: '\n', join: '\n', steps: [ { id: 'reverse_string' } ] }
    ]
  };
  const cli = convertToCliRecipe(recipe);
  const back = convertFromCliRecipe(cli);
  const input = 'cli\nround\ntrip';
  eq('CLI round-trip executes identically',
    await chainOperations(input, back.steps),
    await chainOperations(input, recipe.steps));
  ok('CLI loop encoded with discriminator', cli.operations.some(o => o.loop === 'repeat'));
}

// 8. HEADLINE: AES-128 rounds expressed as a 9x loop reproduce the FIPS KAT.
{
  const KEY = '000102030405060708090a0b0c0d0e0f';
  const PT = '00112233445566778899aabbccddeeff';
  const KAT = '69c4e0d86a7b0430d8cdb78070b4c55a';

  const expanded = await applyOperation('aes_key_expansion', KEY, {});
  const rk = (n) => expanded.slice(n * 32, n * 32 + 32); // 16 bytes = 32 hex chars

  // iterationParams: child index 3 is the AddRoundKey step; round i (0..8)
  // uses round key (i+1).
  const iterationParams = [];
  for (let i = 0; i < 9; i++) iterationParams.push({ 3: { roundKey: rk(i + 1) } });

  const aesRecipe = [
    { id: 'aes_addroundkey', params: { roundKey: rk(0) } },
    { kind: 'loop', mode: 'repeat', times: 9, iterationParams, steps: [
      { id: 'aes_subbytes' },
      { id: 'aes_shiftrows' },
      { id: 'aes_mixcolumns' },
      { id: 'aes_addroundkey', params: { roundKey: '' } }
    ] },
    { id: 'aes_subbytes' },
    { id: 'aes_shiftrows' },
    { id: 'aes_addroundkey', params: { roundKey: rk(10) } }
  ];

  const result = await chainOperations(PT, aesRecipe);
  eq('AES-128 as a 9x loop == FIPS KAT', result, KAT);

  // Same recipe, round-tripped through code, still reproduces the KAT.
  const parsed = codeToRecipe(recipeToCode(aesRecipe), opsMap);
  eq('AES loop recipe KAT survives code round-trip', await chainOperations(PT, parsed), KAT);

  // 9. Graph: the AES recipe becomes an acyclic node chain (the repeat loop is
  //    one loop group node, run through the recipe engine) and executes to the
  //    same KAT through the real graph engine.
  const { nodes, connections } = recipeToGraph(aesRecipe, opsMap);
  ok('recipeToGraph produced a chain (no cycles possible)', nodes.length >= 3 && connections.length === nodes.length - 1);
  const { makeLoopAwareApply } = await import('../src/lib/graphModel.js');
  const { results, errors } = await executeGraph({ nodes, connections, inputValue: PT, applyOperation: makeLoopAwareApply(nodes, applyOperation, chainOperations), inputNodeId: 'input' });
  eq('graph has no node errors', errors.size, 0);
  eq('AES recipe loaded into graph == FIPS KAT', resultToString(results.get('output')), KAT);

  // flattenRecipe unrolls the repeat into the full 1 + 9*4 + 3 = 40 op chain.
  eq('flattenRecipe unrolls repeat loop length', flattenRecipe(aesRecipe).length, 1 + 9 * 4 + 3);
}

// 10. forEach is linear-only for the graph: flatten throws, not silently wrong.
{
  const fe = [ { kind: 'loop', mode: 'forEach', delimiter: '\n', steps: [ { id: 'rot13' } ] } ];
  await throws('flattenRecipe rejects forEach for the graph', () => { flattenRecipe(fe); }, /forEach/i);
}

// 11. graphToRecipe linearises a chain back to a flat recipe.
{
  const flat = [ { id: 'base64_encode' }, { id: 'hex_encode' } ];
  const { nodes, connections } = recipeToGraph(flat, opsMap);
  const back = graphToRecipe(nodes, connections);
  eq('graphToRecipe recovers the op ids', back.map(s => s.id).join(','), 'base64_encode,hex_encode');
}

// --- summary ---
console.log(`\n============================================================`);
console.log(`Results: ${pass} passed, ${fail} failed`);
if (failures.length) { console.log('\nFailures:'); failures.forEach(f => console.log('  - ' + f)); }
await server.close();
process.exit(fail === 0 ? 0 : 1);
