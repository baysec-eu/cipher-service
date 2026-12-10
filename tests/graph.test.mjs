// Correctness tests for the GRAPH / CIRCUIT subsystem.
//
// These exercise the pure graph engine extracted into src/lib/circuit.js
// exactly as the live CircuitCanvas component drives it: nodes + connections
// in memory, executed through the real applyOperation dispatcher from
// src/lib/index.js. Run with: node tests/graph.test.mjs
//
// Loader mirrors test-operations.mjs (Vite SSR + webcrypto polyfills).

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const lib = await server.ssrLoadModule('./src/lib/index.js');
const circuit = await server.ssrLoadModule('./src/lib/circuit.js');

const { applyOperation, chainOperations } = lib;
const {
  executeGraph,
  buildTopologicalOrder,
  serializeGraph,
  deserializeGraph,
  getPortValue,
  resultToString,
  collectNodeInputs,
  resolveParams
} = circuit;

let pass = 0;
let fail = 0;
const failures = [];

function ok(name, cond, detail = '') {
  if (cond) {
    pass++;
    console.log(`  PASS  ${name}`);
  } else {
    fail++;
    failures.push(`${name}${detail ? ' :: ' + detail : ''}`);
    console.log(`  FAIL  ${name}${detail ? ' :: ' + detail : ''}`);
  }
}

function eq(name, actual, expected) {
  ok(name, actual === expected, `got ${JSON.stringify(actual)} expected ${JSON.stringify(expected)}`);
}

// Convenience node/connection builders matching CircuitCanvas shapes.
const inputNode = (id, value) => ({ id, type: 'input', name: id, outputs: ['output'], value });
const opNode = (id, opId, parameters = {}) => ({
  id, type: 'operation', name: opId, operation: { id: opId },
  inputs: ['input'], outputs: ['output'], parameters
});
const outNode = (id = 'output') => ({ id, type: 'output', name: 'Output', inputs: ['input'] });
const dataEdge = (from, to, toPort = 'input') => ({ id: `${from}->${to}:${toPort}`, from, fromPort: 'output', to, toPort, kind: toPort === 'input' ? 'data' : 'parameter' });

console.log('\n=== GRAPH / CIRCUIT subsystem tests ===\n');

// ---------------------------------------------------------------------------
// 1. Linear 3-node chain produces the same result as chainOperations.
// ---------------------------------------------------------------------------
{
  const input = 'Hello World';
  const nodes = [
    inputNode('input', input),
    opNode('n1', 'base64_encode'),
    opNode('n2', 'hex_encode'),
    outNode('output')
  ];
  const connections = [
    dataEdge('input', 'n1'),
    dataEdge('n1', 'n2'),
    dataEdge('n2', 'output')
  ];
  const { results, errors } = await executeGraph({ nodes, connections, inputValue: input, applyOperation });
  const expected = await chainOperations(input, [{ id: 'base64_encode' }, { id: 'hex_encode' }]);

  eq('1a linear chain final node == chainOperations', results.get('n2'), expected);
  eq('1b linear chain output node == chainOperations', results.get('output'), expected);
  ok('1c linear chain has no errors', errors.size === 0, [...errors].map(e => e.join(': ')).join('; '));
}

// ---------------------------------------------------------------------------
// 2. A parameter-port wire overrides a typed param (and mix resolves right).
// ---------------------------------------------------------------------------
{
  const input = 'Hello World';
  // caesar node has typed shift=3, but a source node feeds '5' into the shift port.
  const nodes = [
    inputNode('input', input),
    inputNode('five', '5'),
    opNode('caesar', 'caesar', { shift: 3 }),
    outNode('output')
  ];
  const connections = [
    dataEdge('input', 'caesar'),
    dataEdge('five', 'caesar', 'shift'),
    dataEdge('caesar', 'output')
  ];
  const { results } = await executeGraph({ nodes, connections, inputValue: input, applyOperation });
  const expectWired = await applyOperation('caesar', input, { shift: '5' });
  const typedOnly = await applyOperation('caesar', input, { shift: 3 });

  eq('2a wired param overrides typed param', results.get('caesar'), expectWired);
  ok('2b wired result differs from typed-only', results.get('caesar') !== typedOnly,
    `wired=${results.get('caesar')} typed=${typedOnly}`);

  // Pure resolveParams: wired beats typed.
  const resolved = resolveParams({ parameters: { shift: 3 } }, { shift: '5' }, null);
  eq('2c resolveParams precedence (wired > typed)', resolved.shift, '5');
  // No wire -> typed value kept.
  const resolved2 = resolveParams({ parameters: { shift: 3 } }, {}, null);
  eq('2d resolveParams keeps typed when unwired', resolved2.shift, 3);
}

// ---------------------------------------------------------------------------
// 2b. Multi-param op with a MIX of typed + wired params (aes-style via xor).
//     xor_bitwise: main input + input2 wired, format typed.
// ---------------------------------------------------------------------------
{
  const nodes = [
    inputNode('input', 'ABC'),
    inputNode('key', 'abc'),
    opNode('xor', 'xor_bitwise', { input2: '', format: 'text' }),
    outNode('output')
  ];
  const connections = [
    dataEdge('input', 'xor'),
    dataEdge('key', 'xor', 'input2'),
    dataEdge('xor', 'output')
  ];
  const { results, errors } = await executeGraph({ nodes, connections, inputValue: 'ABC', applyOperation });
  const xorResult = results.get('xor');
  // 0x41^0x61 = 0x20 (x3) -> "202020"
  eq('3a xor_bitwise two sources -> correct hex', xorResult && xorResult.hex, '202020');
  ok('3b xor_bitwise no node errors', errors.size === 0, [...errors].map(e => e.join(': ')).join('; '));

  // Independent reference XOR.
  const a = [...'ABC'].map(c => c.charCodeAt(0));
  const b = [...'abc'].map(c => c.charCodeAt(0));
  const refHex = a.map((x, i) => (x ^ b[i]).toString(16).padStart(2, '0')).join('');
  eq('3c xor matches independent reference', xorResult && xorResult.hex, refHex);
}

// ---------------------------------------------------------------------------
// 4. A cycle is detected and reported (no hang, per-node error).
// ---------------------------------------------------------------------------
{
  const nodes = [
    inputNode('input', 'x'),
    opNode('a', 'base64_encode'),
    opNode('b', 'hex_encode')
  ];
  const connections = [
    dataEdge('input', 'a'),
    dataEdge('a', 'b'),
    dataEdge('b', 'a') // cycle a <-> b
  ];
  const topo = buildTopologicalOrder(nodes.map(n => n.id), connections);
  ok('4a buildTopologicalOrder reports a cycle', Array.isArray(topo.cycle) && topo.cycle.length > 0, JSON.stringify(topo.cycle));
  ok('4b cycle contains both looped nodes', topo.cycle.includes('a') && topo.cycle.includes('b'));

  const { errors } = await executeGraph({ nodes, connections, inputValue: 'x', applyOperation });
  ok('4c cycle nodes carry an error', errors.has('a') && errors.has('b'));
  ok('4d cycle error message is descriptive', /cycle/i.test(errors.get('a') || ''), errors.get('a'));
}

// ---------------------------------------------------------------------------
// 5. serialize -> deserialize yields an identical graph.
// ---------------------------------------------------------------------------
{
  const nodes = [
    inputNode('input', 'Hello'),
    opNode('n1', 'caesar', { shift: 7 }),
    inputNode('five', '5'),
    outNode('output')
  ];
  const connections = [
    dataEdge('input', 'n1'),
    dataEdge('five', 'n1', 'shift'),
    dataEdge('n1', 'output')
  ];
  const serialized = serializeGraph({ nodes, connections, variables: { foo: 'bar' } });
  const roundTripped = JSON.parse(JSON.stringify(serialized));
  const restored = deserializeGraph(roundTripped);

  eq('5a nodes survive round-trip', JSON.stringify(restored.nodes), JSON.stringify(nodes));
  eq('5b connections survive round-trip', JSON.stringify(restored.connections), JSON.stringify(connections));
  eq('5c variables survive round-trip', JSON.stringify(restored.variables), JSON.stringify({ foo: 'bar' }));

  // Executing the restored graph gives the same output as the original.
  const r1 = await executeGraph({ nodes, connections, inputValue: 'Hello', applyOperation });
  const r2 = await executeGraph({ nodes: restored.nodes, connections: restored.connections, inputValue: 'Hello', applyOperation });
  eq('5d restored graph executes identically', r1.results.get('output'), r2.results.get('output'));

  // Bad format throws.
  let threw = false;
  try { deserializeGraph({ format: 'nope' }); } catch { threw = true; }
  ok('5e deserialize rejects invalid format', threw);
}

// ---------------------------------------------------------------------------
// 6. An op error is captured on the node, not thrown globally; other nodes run.
// ---------------------------------------------------------------------------
{
  const nodes = [
    inputNode('input', 'Hello'),
    opNode('good', 'base64_encode'),
    opNode('bad', 'this_operation_does_not_exist'),
    outNode('output')
  ];
  const connections = [
    dataEdge('input', 'good'),
    dataEdge('good', 'bad'),
    dataEdge('bad', 'output')
  ];
  let threwGlobally = false;
  let result;
  try {
    result = await executeGraph({ nodes, connections, inputValue: 'Hello', applyOperation });
  } catch {
    threwGlobally = true;
  }
  ok('6a executeGraph does not throw on a failing node', !threwGlobally);
  ok('6b failing node has an error recorded', result && result.errors.has('bad'), result && [...result.errors].join());
  ok('6c healthy upstream node still produced output', result && result.results.has('good'));
  eq('6d good node output is correct', result && result.results.get('good'), await applyOperation('base64_encode', 'Hello', {}));
}

// ---------------------------------------------------------------------------
// 7. Unconnected required input is reported (not silently skipped).
// ---------------------------------------------------------------------------
{
  const nodes = [
    inputNode('input', 'Hello'),
    opNode('orphan', 'base64_encode'),            // no inbound edge
    opNode('paramonly', 'caesar', { shift: 3 }),  // only a param wire, no data input
    inputNode('five', '5')
  ];
  const connections = [
    dataEdge('five', 'paramonly', 'shift')
  ];
  const { errors } = await executeGraph({ nodes, connections, inputValue: 'Hello', applyOperation });
  ok('7a orphan node reports unconnected input', /not connected/i.test(errors.get('orphan') || ''), errors.get('orphan'));
  ok('7b param-only node reports missing main input', /main input not connected/i.test(errors.get('paramonly') || ''), errors.get('paramonly'));
}

// ---------------------------------------------------------------------------
// 8. Multi-OUTPUT routing: getPortValue selects a named port from an object
//    result; resultToString coerces object/number/bytes results safely.
// ---------------------------------------------------------------------------
{
  const objResult = { hex: 'deadbeef', text: 'xx', bytes: [222, 173, 190, 239], result: new Uint8Array([1]) };
  eq('8a getPortValue selects named output port', getPortValue(objResult, 'hex'), 'deadbeef');
  eq('8b getPortValue default port returns whole result', getPortValue(objResult, 'output'), objResult);
  eq('8c getPortValue passthrough for string result', getPortValue('plain', 'output'), 'plain');

  eq('8d resultToString object prefers hex', resultToString(objResult), 'deadbeef');
  eq('8e resultToString number -> string', resultToString(7), '7');
  eq('8f resultToString Uint8Array -> hex', resultToString(new Uint8Array([0, 255, 16])), '00ff10');
  eq('8g resultToString null -> empty', resultToString(null), '');
  eq('8h resultToString string passthrough', resultToString('abc'), 'abc');

  // Integration: route a named output port of an object-returning op downstream.
  const nodes = [
    inputNode('input', 'ABC'),
    inputNode('key', 'abc'),
    { id: 'xor', type: 'operation', name: 'xor', operation: { id: 'xor_bitwise' },
      inputs: ['input'], outputs: ['output', 'hex', 'text'], parameters: { input2: '', format: 'text' } },
    outNode('output')
  ];
  const connections = [
    dataEdge('input', 'xor'),
    dataEdge('key', 'xor', 'input2'),
    { id: 'xor->out', from: 'xor', fromPort: 'hex', to: 'output', toPort: 'input', kind: 'data' }
  ];
  const { results } = await executeGraph({ nodes, connections, inputValue: 'ABC', applyOperation });
  eq('8i multi-output port routes hex field downstream', results.get('output'), '202020');
}

// ---------------------------------------------------------------------------
// 9. Edge cases: empty input, unicode/multibyte round-trip through a chain.
// ---------------------------------------------------------------------------
{
  // Empty input through base64 encode/decode round-trips to empty.
  const nodes = [
    inputNode('input', ''),
    opNode('enc', 'base64_encode'),
    opNode('dec', 'base64_decode'),
    outNode('output')
  ];
  const connections = [dataEdge('input', 'enc'), dataEdge('enc', 'dec'), dataEdge('dec', 'output')];
  const { results, errors } = await executeGraph({ nodes, connections, inputValue: '', applyOperation });
  eq('9a empty input base64 round-trip', results.get('output'), '');
  ok('9b empty input no errors', errors.size === 0);

  // Unicode round-trip.
  const uni = 'Zażółć gęślą jaźń - 日本語 - 🔐';
  const r = await executeGraph({ nodes, connections, inputValue: uni, applyOperation });
  eq('9c unicode base64 round-trip', r.results.get('output'), uni);
}

// ---------------------------------------------------------------------------
// 10. collectNodeInputs distinguishes main data input from parameter ports.
// ---------------------------------------------------------------------------
{
  const nodeResults = new Map([['s1', 'MAIN'], ['s2', 'PARAM']]);
  const inbound = [
    { from: 's1', fromPort: 'output', to: 'x', toPort: 'input' },
    { from: 's2', fromPort: 'output', to: 'x', toPort: 'input2' }
  ];
  const collected = collectNodeInputs({ id: 'x', parameters: { input2: '' } }, inbound, nodeResults);
  eq('10a main input captured', collected.inputData, 'MAIN');
  ok('10b hasDataInput true', collected.hasDataInput === true);
  eq('10c param override captured', collected.paramOverrides.input2, 'PARAM');
}

// ---------------------------------------------------------------------------
// 11. Multi-param crypto op (aes_encrypt: key/iv/mode...) assembles the exact
//     params object from a MIX of wired ports and typed fields. Wired key+iv
//     win; typed mode and the rest are preserved. This is the mechanism that
//     lets aes_encrypt / aes_decrypt work in graph mode via parameter ports.
// ---------------------------------------------------------------------------
{
  const aesNode = {
    id: 'aes', type: 'operation', name: 'aes_encrypt', operation: { id: 'aes_encrypt' },
    inputs: ['input'],
    parameters: { key: 'typed-key', iv: '', mode: 'CBC', keyFormat: 'utf8', keyDerivation: '', salt: '', iterations: '', associatedData: '', outputFormat: 'base64' }
  };
  const nodeResults = new Map([['ksrc', 'wired-key'], ['ivsrc', 'wired-iv']]);
  const inbound = [
    { from: 'input', fromPort: 'output', to: 'aes', toPort: 'input' },
    { from: 'ksrc', fromPort: 'output', to: 'aes', toPort: 'key' },
    { from: 'ivsrc', fromPort: 'output', to: 'aes', toPort: 'iv' }
  ];
  nodeResults.set('input', 'secret');
  const { inputData, hasDataInput, paramOverrides } = collectNodeInputs(aesNode, inbound, nodeResults);
  const resolved = resolveParams(aesNode, paramOverrides, null);
  eq('11a aes main input routed', inputData, 'secret');
  ok('11b aes has data input', hasDataInput === true);
  eq('11c aes wired key overrides typed', resolved.key, 'wired-key');
  eq('11d aes wired iv overrides typed', resolved.iv, 'wired-iv');
  eq('11e aes typed mode preserved', resolved.mode, 'CBC');
  eq('11f aes typed outputFormat preserved', resolved.outputFormat, 'base64');
}

// ---------------------------------------------------------------------------
console.log(`\n=== RESULT: ${pass} passed, ${fail} failed ===`);
if (fail > 0) {
  console.log('\nFailures:');
  failures.forEach(f => console.log('  - ' + f));
}
await server.close();
process.exit(fail > 0 ? 1 : 0);
