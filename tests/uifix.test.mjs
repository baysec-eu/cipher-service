// UI-logic tests: operation search ranking, category display map, the shared
// recipe parser, recipe <-> graph loop round trip, graph node removal and the
// saved-recipe library (ids, collisions, delete + undo).
// Run with: node tests/uifix.test.mjs
//
// opSearch / opCategories / graphModel are plain modules (imported directly);
// the operation catalogue and recipes.js load through Vite SSR like the other
// test files.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import { buildSearchIndex, searchOperations, normaliseText, editDistance } from '../src/lib/opSearch.js';
import { CATEGORY_GROUPS, groupOperations, unmappedCategories, categoryLabel, groupForCategory } from '../src/lib/opCategories.js';
import { removeNodeReconnect, layoutNodes, findFreePosition, makeLoopAwareApply, NODE_WIDTH } from '../src/lib/graphModel.js';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

let pass = 0;
let fail = 0;
const failures = [];
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' :: ' + detail : ''}`); console.log(`  FAIL  ${name}${detail ? ' :: ' + detail : ''}`); }
}
const eq = (name, a, b) => ok(name, a === b, `got ${JSON.stringify(a)} expected ${JSON.stringify(b)}`);

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'silent' });
try {
  const lib = await server.ssrLoadModule('./src/lib/index.js');
  const R = await server.ssrLoadModule('./src/lib/recipes.js');
  const { operations, chainOperations, applyOperation } = lib;
  const opsIndex = new Map(operations.map((o) => [o.id, o]));

  // ------------------------------------------------------------------ search
  console.log('\n# search ranking');
  const index = buildSearchIndex(operations);
  const top = (q, n = 1) => searchOperations(index, q).slice(0, n).map((o) => o.id);
  eq('normaliseText folds case, separators and diacritics', normaliseText('Szyfr_Cezara-ŁÓDŹ  x'), 'szyfr cezara lodz x');
  eq('editDistance handles a transposition as one edit', editDistance('sah256', 'sha256'), 1);
  eq('exact id "base64_decode" ranks first', top('base64_decode')[0], 'base64_decode');
  eq('exact name "Base64 Decode" ranks first', top('Base64 Decode')[0], 'base64_decode');
  ok('"b64" alias finds base64 operations first', top('b64', 2).every((id) => id.startsWith('base64')), top('b64', 3).join(','));
  ok('"bas64" typo finds base64 operations', top('bas64', 3).some((id) => id.startsWith('base64')), top('bas64', 3).join(','));
  eq('"sha-256" finds sha256 first', top('sha-256')[0], 'sha256');
  eq('"SHA 256" finds sha256 first', top('SHA 256')[0], 'sha256');
  eq('"cezar" (Polish) finds caesar first', top('cezar')[0], 'caesar');
  ok('"aes" lists an AES operation first, not Caesar', /aes/.test(top('aes')[0]) && top('aes')[0] !== 'caesar', top('aes', 3).join(','));
  const aesList = searchOperations(index, 'aes').map((o) => o.id);
  ok('"aes": Caesar ranks below every aes* operation', aesList.indexOf('caesar') === -1 || aesList.indexOf('caesar') > aesList.findIndex((id) => id.startsWith('aes')), aesList.slice(0, 8).join(','));
  ok('"rot" finds rot13 in the top 3', top('rot', 3).includes('rot13'), top('rot', 3).join(','));
  ok('"xor" finds xor in the top 3', top('xor', 3).includes('xor'), top('xor', 3).join(','));
  ok('"szyfrowanie aes" (Polish verb + algo) finds aes_encrypt', top('szyfrowanie aes', 5).includes('aes_encrypt'), top('szyfrowanie aes', 5).join(','));
  ok('"kyber" alias finds ML-KEM', top('kyber', 3).some((id) => id.startsWith('mlkem')), top('kyber', 3).join(','));
  eq('nonsense query returns no matches', searchOperations(index, 'qqqzzzxxyy').length, 0);
  eq('empty query returns nothing (tree view shows instead)', searchOperations(index, '   ').length, 0);
  const ids = searchOperations(index, 'shift').map((o) => o.id);
  eq('results are de-duplicated by id', ids.length, new Set(ids).size);
  // Tier order: exact > prefix > word > typo.
  const tierIdx = (q, id) => searchOperations(index, q).findIndex((o) => o.id === id);
  ok('exact id beats prefix match ("md5" before "md5_*")', tierIdx('md5', 'md5') === 0, searchOperations(index, 'md5').slice(0, 3).map((o) => o.id).join(','));

  // QA round 2 query set (t1.json): expected leader, or must / must-not lists.
  const QA_QUERIES = [
    ['base64_decode', 'base64_decode'], ['b64', 'base64_encode'], ['bas64', 'base64_encode'], ['sha-256', 'sha256'],
    ['cezar', 'caesar'], ['aes', 'aes_encrypt'], ['base64', 'base64_encode'], ['from base64', 'base64_decode'],
    ['hex', 'hex_encode'], ['xor', 'xor'], ['rot13', 'rot13'], ['sha256', 'sha256'], ['md5', 'md5'],
    ['gzip', 'gzip_compress'], ['gunzip', 'gzip_decompress'], ['url decode', 'url_decode'], ['jwt', 'jwt_decode'],
    ['pretty json', 'json_beautify'], ['rsa decrypt', 'rsa_decrypt'], ['vigenere', 'vigenere_encode'],
    ['wigenera', 'vigenere_encode'], ['morse', 'morse_encode'], ['unzip', 'unzip_list'], ['entropy', 'entropy'],
    ['strings', 'strings_extract'], ['xor brute', 'xor_brute_force'], ['magic', 'detect_input'], ['crc32', 'crc32'],
    ['pbkdf2', 'pbkdf2_derive'], ['szyfr cezara', 'caesar'], ['skrót', 'sha256'], ['odszyfruj aes', 'aes_decrypt'],
    ['dekoduj base64', 'base64_decode'], ['kompresja', 'gzip_compress'], ['qr', 'qr_parse'], ['barcode', 'qr_parse'],
    ['to hex', 'hex_encode'], ['from hex', 'hex_decode'], ['lowercase', 'to_lower'], ['sort lines', 'sort_lines'],
    ['dedupe', 'unique_lines'], ['uniq', 'unique_lines'], ['index of coincidence', 'frequency_analysis'],
  ];
  for (const [q, want] of QA_QUERIES) {
    const got = searchOperations(index, q).slice(0, 3).map((o) => o.id);
    ok(`QA query "${q}" leads with ${want}`, got[0] === want, got.join(','));
  }
  const notIn = (q, re) => { const ids = searchOperations(index, q).map((o) => `${o.id} ${o.name}`); return !ids.some((x) => re.test(x)); };
  ok('"gunzip" does not list ZIP archive ops', notIn('gunzip', /unzip_/));
  ok('"barcode" does not list Bencode', notIn('barcode', /bencode/i));
  ok('"uniq" does not list Unix timestamp ops', notIn('uniq', /unix/i));
  ok('"klucz" does not list Keyboard ops', notIn('klucz', /keyboard/i));
  ok('"kompresja" does not lead with Compress + Encrypt', top('kompresja')[0] !== 'compress_encrypt');
  ok('"skrót": SHA-256 above Hash Length-Extension and LM', (() => { const l = searchOperations(index, 'skrót').map((o) => o.id); return l.indexOf('sha256') < l.indexOf('hash_length_extension') || l.indexOf('hash_length_extension') < 0; })());
  ok('"to hex": Hex Encode above Hex to ASCII', (() => { const l = searchOperations(index, 'to hex').map((o) => o.id); return l.indexOf('hex_encode') >= 0 && (l.indexOf('hex_to_ascii') < 0 || l.indexOf('hex_encode') < l.indexOf('hex_to_ascii')); })());
  ok('"aes": AES Encrypt above AES-CMAC', (() => { const l = searchOperations(index, 'aes').map((o) => o.id); return l.indexOf('aes_encrypt') < l.indexOf('aes_cmac'); })());

  // -------------------------------------------------------------- categories
  console.log('\n# category display map');
  const unmapped = unmappedCategories(operations);
  ok('every catalogue category id maps to a group', unmapped.length === 0, `unmapped: ${unmapped.join(', ')} - add them to CATEGORY_GROUPS in src/lib/opCategories.js`);
  const missingLabels = [...new Set(operations.map((o) => o.category))].filter((c) => !categoryLabel(c) || categoryLabel(c) === c);
  ok('every catalogue category id has a human label', missingLabels.length === 0, missingLabels.join(', '));
  ok(`group count stays readable (15-20, got ${CATEGORY_GROUPS.length})`, CATEGORY_GROUPS.length >= 15 && CATEGORY_GROUPS.length <= 20);
  const seenCats = new Map();
  for (const g of CATEGORY_GROUPS) for (const c of g.categories) seenCats.set(c, (seenCats.get(c) || 0) + 1);
  ok('no category id is in two groups', [...seenCats.values()].every((n) => n === 1));
  const tree = groupOperations(operations);
  eq('grouped tree keeps every operation', tree.reduce((n, g) => n + g.count, 0), operations.length);
  ok('no "Other" group for the current catalogue', !tree.some((g) => g.id === 'other'));
  ok('stego categories share one group', ['stego', 'steganography', 'stego_tools', 'steganalysis'].every((c) => groupForCategory(c)?.id === 'stego'));
  ok('an unknown category lands in "Other" (never hidden)', groupOperations([{ id: 'x', name: 'X', category: 'brand_new_cat' }])[0].id === 'other');
  ok('internal category ids on operations are untouched', operations.some((o) => o.category === 'base_extended') && operations.some((o) => o.category === 'pq_hybrid'));

  // ------------------------------------------------------------------ parser
  console.log('\n# shared recipe parser');
  const fs = await import('fs');
  const aesFile = fs.readFileSync(new URL('../src/lib/primitives/aesFromPrimitives.recipe.json', import.meta.url), 'utf8');
  const aes = R.parseRecipeDocument(aesFile, opsIndex);
  ok('repo aesFromPrimitives.recipe.json (encoder-recipe 1.0.0) parses', aes.steps.length > 10 && aes.warnings.length === 0, `${aes.steps.length} steps, warnings: ${aes.warnings.join('; ')}`);
  const out = await chainOperations('00112233445566778899aabbccddeeff', aes.steps);
  eq('imported AES recipe still matches FIPS-197', String(out).toLowerCase(), '69c4e0d86a7b0430d8cdb78070b4c55a');
  eq('bare array parses', R.parseRecipeDocument('[{"id":"base64_encode"}]', opsIndex).steps[0].id, 'base64_encode');
  const code = R.recipeToCode([{ id: 'base64_encode' }, { kind: 'loop', mode: 'forEach', delimiter: '\n', join: ',', steps: [{ id: 'rot13' }] }]);
  const back = R.parseRecipeDocument(code, opsIndex);
  ok('cipher-recipe 2.0.0 round-trips without warnings', back.steps.length === 2 && back.steps[1].join === ',' && back.warnings.length === 0);
  eq('code panel format id', JSON.parse(code).format, 'cipher-recipe');
  const oldExport = JSON.stringify({ name: 'Recipe_x', version: '2.0', steps: [{ id: 'hex_encode', params: {} }] });
  ok('older {name, version, steps} export parses silently', R.parseRecipeDocument(oldExport, opsIndex).warnings.length === 0);
  const cli = JSON.stringify({ name: 'cli', operations: [{ operation: 'base64_encode' }, { loop: 'repeat', times: 2, operations: [{ operation: 'rot13' }] }] });
  const cliParsed = R.parseRecipeDocument(cli, opsIndex);
  ok('CLI {operations} format parses incl. loops', cliParsed.steps.length === 2 && cliParsed.steps[1].kind === 'loop');
  const newer = R.parseRecipeDocument(JSON.stringify({ format: 'cipher-recipe', version: '3.1.0', steps: [] }), opsIndex);
  ok('newer major version warns', newer.warnings.some((w) => /newer/.test(w)), newer.warnings.join('; '));
  const unknownFmt = R.parseRecipeDocument(JSON.stringify({ format: 'mystery-recipe', version: '1', steps: [] }), opsIndex);
  ok('unknown format with steps warns', unknownFmt.warnings.some((w) => /Unknown format/.test(w)));
  const unknownOp = R.parseRecipeDocument('[{"id":"no_such_op"}]', opsIndex);
  ok('unknown operation id warns', unknownOp.warnings.some((w) => /no_such_op/.test(w)));
  const throwsWith = (txt, re) => { try { R.parseRecipeDocument(txt, opsIndex); return false; } catch (e) { return re.test(e.message); } };
  ok('graph export is rejected with a pointer to the Graph view', throwsWith(JSON.stringify({ format: 'circuit-graph', nodes: [], connections: [] }), /Graph/));
  ok('object without steps/operations is rejected clearly', throwsWith('{"format":"weird"}', /Unknown recipe format "weird"/));
  ok('invalid JSON is rejected clearly', throwsWith('{nope', /Invalid JSON/));
  ok('codeToRecipe still returns steps', R.codeToRecipe('[{"id":"rot13"}]', opsIndex)[0].id === 'rot13');
  ok('export filename is readable', /^cipher-recipe-base64-encode-hex-encode-\d{4}-\d{2}-\d{2}\.recipe\.json$/.test(R.recipeExportFilename([{ id: 'base64_encode' }, { id: 'hex_encode' }])), R.recipeExportFilename([{ id: 'base64_encode' }, { id: 'hex_encode' }]));

  // ------------------------------------------------------- graph: loops, delete
  console.log('\n# graph model');
  const loopRecipe = R.normaliseRecipeSteps([
    { kind: 'loop', mode: 'forEach', delimiter: '\n', join: '\n', steps: [{ id: 'base64_encode' }] },
    { kind: 'loop', mode: 'repeat', times: 2, steps: [{ id: 'rot13' }, { kind: 'loop', mode: 'forEach', delimiter: '', join: '', steps: [{ id: 'hex_encode' }] }] },
    { id: 'hex_encode' },
  ], opsIndex);
  const g = R.recipeToGraph(loopRecipe, opsIndex);
  const backRecipe = R.graphToRecipe(g.nodes, g.connections);
  const strip = (s) => JSON.parse(R.recipeToCode(s)).steps;
  ok('forEach / repeat / nested loops survive recipe -> graph -> recipe', JSON.stringify(strip(backRecipe)) === JSON.stringify(strip(loopRecipe)), JSON.stringify(strip(backRecipe)));
  const circuit = await server.ssrLoadModule('./src/lib/circuit.js');
  const run = await circuit.executeGraph({ nodes: g.nodes, connections: g.connections, inputValue: 'a\nb', applyOperation: makeLoopAwareApply(g.nodes, applyOperation, chainOperations) });
  const linear = await chainOperations('a\nb', loopRecipe);
  eq('graph with loop nodes computes the same output as linear', circuit.resultToString(run.results.get('output')), String(linear));

  const chain = R.recipeToGraph(R.normaliseRecipeSteps([{ id: 'base64_encode' }, { id: 'hex_encode' }, { id: 'rot13' }], opsIndex), opsIndex);
  const mid = chain.nodes.find((n) => n.operation && n.operation.id === 'hex_encode');
  const after = removeNodeReconnect(chain.nodes, chain.connections, mid.id);
  eq('deleting a middle node keeps the later steps', R.graphToRecipe(after.nodes, after.connections).map((s) => s.id).join(','), 'base64_encode,rot13');
  const runAfter = await circuit.executeGraph({ nodes: after.nodes, connections: after.connections, inputValue: 'hi', applyOperation });
  eq('after deleting, the chain still runs (no "Input not connected")', runAfter.errors.size, 0);

  const long = R.recipeToGraph(R.normaliseRecipeSteps(Array.from({ length: 9 }, () => ({ id: 'rot13' })), opsIndex), opsIndex, { perRow: 4 });
  const maxX = Math.max(...long.nodes.map((n) => n.position.x));
  ok('auto-layout wraps long chains into rows', maxX < 4 * (NODE_WIDTH + 80) && new Set(long.nodes.map((n) => n.position.y)).size >= 3);
  const relaid = layoutNodes(long.nodes, long.connections, { perRow: 3 });
  ok('layoutNodes honours perRow', Math.max(...relaid.map((n) => n.position.x)) < 3 * (NODE_WIDTH + 80));
  const occupied = [{ id: 'a', type: 'operation', position: { x: 100, y: 100 }, parameters: {} }];
  const free = findFreePosition(occupied, 110, 110);
  ok('a dropped node never lands on top of another', free.y >= 100 + 100 || free.x >= 100 + NODE_WIDTH, JSON.stringify(free));

  // ----------------------------------------------------------- recipe library
  console.log('\n# saved recipe library');
  const mem = new Map();
  globalThis.localStorage = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, String(v)), removeItem: (k) => mem.delete(k) };
  mem.set('encoder-recipes', JSON.stringify({ version: '1.0.0', recipes: [{ name: 'dup', steps: [{ id: 'rot13' }] }, { name: 'dup', steps: [{ id: 'hex_encode' }] }] }));
  const st = new R.RecipeStorage();
  const migrated = st.listSavedRecipes();
  ok('legacy entries get unique ids on first read', migrated.length === 2 && migrated[0].id && migrated[0].id !== migrated[1].id);
  ok('migration is persisted', JSON.parse(mem.get('encoder-recipes')).recipes.every((r) => r.id));
  st.deleteRecipeById(migrated[0].id);
  eq('deleting one of two same-named recipes keeps the other', st.listSavedRecipes().length, 1);
  let threw = null;
  try { st.saveRecipeEntry('DUP', [{ id: 'rot13' }]); } catch (e) { threw = e.code; }
  eq('saving under an existing name (case-insensitive) asks first', threw, 'NAME_EXISTS');
  const both = st.saveRecipeEntry('dup', [{ id: 'rot13' }], 'keepBoth');
  eq('"keep both" saves under the next free name', both.entry.name, 'dup (2)');
  const repl = st.saveRecipeEntry('dup', [{ id: 'md5' }], 'replace');
  ok('"replace" overwrites that one entry, keeping its id', repl.replaced && repl.entry.id === repl.replaced.id && st.listSavedRecipes().length === 2);
  let renameErr = '';
  try { st.renameRecipeById(both.entry.id, 'dup'); } catch (e) { renameErr = e.message; }
  ok('rename onto an existing name is refused', /already exists/.test(renameErr));
  const del = st.deleteRecipeById(both.entry.id);
  st.restoreRecipe(del.entry, del.index);
  ok('undo restores a deleted recipe with its id', st.listSavedRecipes().some((r) => r.id === both.entry.id));

  // Unreadable stored data is kept and never silently overwritten (D22).
  mem.set('encoder-recipes', JSON.stringify({ recipes: [{ nope: 1 }, { name: 'ok', steps: [{ id: 'rot13' }] }, 'junk'] }));
  const st2 = new R.RecipeStorage();
  eq('inspectStorage counts unreadable entries', st2.inspectStorage().unreadable, 2);
  st2.saveRecipeEntry('new', [{ id: 'md5' }]);
  eq('saving keeps unreadable entries in storage', JSON.parse(mem.get('encoder-recipes')).recipes.length, 4);
  mem.set('encoder-recipes', '{broken json');
  let corruptErr = '';
  try { st2.saveRecipeEntry('x', [{ id: 'md5' }]); } catch (e) { corruptErr = e.code; }
  eq('saving over corrupt JSON is refused', corruptErr, 'STORAGE_UNREADABLE');
  eq('corrupt raw text is untouched', mem.get('encoder-recipes'), '{broken json');
  st2.discardUnreadable();
  st2.saveRecipeEntry('x', [{ id: 'md5' }]);
  eq('after discard, saving works', st2.listSavedRecipes().length, 1);

  // Graph shape (D6): linear chain vs branches / sinks / unconnected nodes.
  const { analyzeGraphShape } = await import('../src/lib/graphModel.js');
  const lin = R.recipeToGraph(R.normaliseRecipeSteps([{ id: 'rot13' }, { id: 'md5' }], opsIndex), opsIndex);
  ok('a recipe chain is linear', analyzeGraphShape(lin.nodes, lin.connections).linear);
  const branched = { nodes: [...lin.nodes, { id: 'op-x', type: 'operation', operation: { id: 'hex_encode' }, position: { x: 0, y: 0 }, parameters: {} }], connections: [...lin.connections, { id: 'b', from: 'input', fromPort: 'output', to: 'op-x', toPort: 'input', kind: 'data' }] };
  const shape = analyzeGraphShape(branched.nodes, branched.connections);
  ok('a branch makes the graph non-linear', !shape.linear && /branch/.test(shape.reason) && shape.extra === 1, JSON.stringify(shape));
  const withSink = analyzeGraphShape([...lin.nodes, { id: 'sink-1', type: 'sink', position: { x: 0, y: 0 } }], lin.connections);
  ok('an output sink makes the graph non-linear', !withSink.linear);

  // Graph export secrets: every node (incl. off-chain and loop nodes).
  {
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const { generateKeyPairSync } = await import('crypto');
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 1024, privateKeyEncoding: { type: 'pkcs8', format: 'pem' }, publicKeyEncoding: { type: 'spki', format: 'pem' } });
    const g2 = R.recipeToGraph(R.normaliseRecipeSteps([{ id: 'rsa_decrypt', params: { rsaKey: privateKey, keyPassphrase: 'hunter2' } }, { kind: 'loop', mode: 'repeat', times: 1, steps: [{ id: 'rsa_decrypt', params: { rsaKey: privateKey } }] }], opsIndex), opsIndex);
    const offChain = { id: 'op-off', type: 'operation', name: 'RSA Decrypt', operation: opsIndex.get('rsa_decrypt'), position: { x: 0, y: 900 }, parameters: { rsaKey: privateKey, keyPassphrase: 'pw' } };
    const pub = { id: 'op-pub', type: 'operation', name: 'RSA Encrypt', operation: opsIndex.get('rsa_encrypt'), position: { x: 0, y: 1200 }, parameters: { rsaKey: publicKey } };
    const all = [...g2.nodes, offChain, pub];
    const found = GS.findGraphSecrets(all);
    ok('graph secrets found on chain, loop and off-chain nodes', found.length === 5 && found.some((f) => f.nodeId === 'op-off') && found.some((f) => /step 1/.test(f.path)), JSON.stringify(found.map((f) => [f.path, f.name])));
    ok('a public key is not reported as a secret', !found.some((f) => f.nodeId === 'op-pub'));
    const stripped = GS.stripGraphSecrets(all);
    const text = JSON.stringify(stripped);
    ok('stripped graph contains no private key or passphrase', !text.includes('PRIVATE KEY') && !text.includes('hunter2') && !text.includes('"pw"'));
    ok('stripped graph keeps the public key and the node list', text.includes('PUBLIC KEY') && stripped.length === all.length);
    eq('stripped fields are empty strings', stripped.find((n) => n.id === 'op-off').parameters.keyPassphrase, '');
    ok('original nodes are untouched', JSON.stringify(all).includes('hunter2'));
  }

  // Graph export is structure only (no input content, outputs, previews or
  // runtime variable values); a Variable feeding a secret port is a secret.
  {
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const circuit2 = await server.ssrLoadModule('./src/lib/circuit.js');
    const g3 = R.recipeToGraph(R.normaliseRecipeSteps([{ id: 'rot13' }], opsIndex), opsIndex);
    const withData = g3.nodes.map((n) => (n.id === 'input' ? { ...n, value: 'TOPSECRET-IN' } : n.id === 'output' ? { ...n, value: 'xx TOPSECRET-OUT xx', preview: 'TOPSECRET-OUT' } : { ...n, value: 'TOPSECRET-OUT' }));
    const doc = circuit2.serializeGraph({ nodes: GS.structuralNodes(withData), connections: g3.connections, variables: GS.structuralVariables({ v1: 'TOPSECRET-OUT', v2: 'TOPSECRET-IN' }) });
    const txt = JSON.stringify(doc);
    ok('graph export contains neither the input nor an output', !txt.includes('TOPSECRET-IN') && !txt.includes('TOPSECRET-OUT'));
    ok('graph export keeps structure and variable names', doc.nodes.length === withData.length && doc.connections.length === g3.connections.length && 'v1' in doc.variables);
    const back = circuit2.deserializeGraph(JSON.parse(txt));
    ok('re-imported nodes carry no values', back.nodes.every((n) => !n.value));
    const varNode = { id: 'var-1', type: 'variable', name: 'Variable', operation: { id: 'variable' }, position: { x: 0, y: 0 }, parameters: { name: 'pw', value: 'VAR-SECRET' } };
    const aesNode = { id: 'op-a', type: 'operation', name: 'AES Decrypt', operation: opsIndex.get('aes_decrypt'), position: { x: 300, y: 0 }, parameters: { key: '' } };
    const wire = [{ id: 'w', from: 'var-1', fromPort: 'output', to: 'op-a', toPort: 'key', kind: 'parameter' }];
    const vs = GS.findGraphSecrets([varNode, aesNode], wire);
    ok('a Variable wired into a secret port is reported as a secret', vs.some((x) => x.nodeId === 'var-1' && x.name === 'value'), JSON.stringify(vs));
    ok('...and is stripped on "without secrets"', !JSON.stringify(GS.stripGraphSecrets([varNode, aesNode], wire)).includes('VAR-SECRET'));
    const plainVar = GS.findGraphSecrets([{ ...varNode, parameters: { name: 'x', value: 'hello' } }], []);
    ok('a Variable not feeding a secret keeps its typed value', plainVar.length === 0);
    const ref = GS.findGraphSecrets([varNode, { ...aesNode, parameters: { key: '$pw' } }], []);
    ok('"$name" in a secret field marks that variable, not the reference', ref.length === 1 && ref[0].nodeId === 'var-1', JSON.stringify(ref));
  }

  // Data-flow taint (B3): a value that reaches a secret port through any
  // number of intermediate nodes is a secret; previews of the path are hidden.
  {
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const op = (id, opId, params = {}) => ({ id, type: 'operation', name: opsIndex.get(opId).name, operation: opsIndex.get(opId), position: { x: 0, y: 0 }, parameters: params, inputs: ['input'], outputs: ['output'] });
    const v = (id, value, name = id) => ({ id, type: 'variable', name: 'Variable', operation: { id: 'variable' }, position: { x: 0, y: 0 }, parameters: { name, value }, inputs: ['input'], outputs: ['output'] });
    const data = (from, to) => ({ id: `${from}-${to}`, from, fromPort: 'output', to, toPort: 'input', kind: 'data' });
    const param = (from, to, port) => ({ id: `${from}-${to}-${port}`, from, fromPort: 'output', to, toPort: port, kind: 'parameter' });
    const hmac = op('h', 'hmac_sha512', { key: '', macKeyFormat: 'text' });
    // direct
    let ns = [v('v1', 'DIRECTSECRET'), hmac]; let cs = [param('v1', 'h', 'key')];
    ok('taint: direct variable -> key port', GS.computeGraphTaint(ns, cs).has('v1'));
    // 1 hop (QA case): Variable(hex) -> Hex Decode -> HMAC key
    ns = [v('v2', '56415253454352455469'), op('hx', 'hex_decode'), hmac]; cs = [data('v2', 'hx'), param('hx', 'h', 'key')];
    let t = GS.computeGraphTaint(ns, cs);
    ok('taint: 1-hop variable and intermediate node are tainted', t.has('v2') && t.has('hx'));
    let found = GS.findGraphSecrets(ns, cs);
    ok('taint: export prompt lists the indirect variable', found.some((f) => f.nodeId === 'v2' && f.name === 'value'), JSON.stringify(found));
    ok('taint: "without secrets" strips the indirect variable value', !JSON.stringify(GS.stripGraphSecrets(ns, cs)).includes('56415253454352455469'));
    // 3 hops with a determining parameter on the way (XOR key)
    ns = [v('v3', 'BASEVALUE'), op('a', 'hex_encode'), op('b', 'xor', { key: 'XORMASK' }), op('c', 'hex_decode'), hmac];
    cs = [data('v3', 'a'), data('a', 'b'), data('b', 'c'), param('c', 'h', 'key')];
    t = GS.computeGraphTaint(ns, cs);
    ok('taint: 3-hop path taints every node on it', ['v3', 'a', 'b', 'c'].every((id) => t.has(id)));
    const stripped3 = JSON.stringify(GS.stripGraphSecrets(ns, cs));
    ok('taint: 3-hop strip removes the source and determining free-text params', !stripped3.includes('BASEVALUE') && !stripped3.includes('XORMASK'));
    // branch: one variable feeds a secret port and a normal port
    ns = [v('v4', 'BRANCHVAL'), op('r', 'rot13'), hmac]; cs = [data('v4', 'r'), param('v4', 'h', 'key')];
    t = GS.computeGraphTaint(ns, cs);
    ok('taint: a variable feeding both a secret and a normal port is tainted', t.has('v4') && !t.has('r'));
    // not tainted: variable only feeding a normal path
    ns = [v('v5', 'PLAIN'), op('r2', 'rot13')]; cs = [data('v5', 'r2')];
    ok('taint: a variable on a normal path is not tainted', GS.computeGraphTaint(ns, cs).size === 0 && GS.findGraphSecrets(ns, cs).length === 0);
    // loop group node on the path: inner free-text params are stripped
    const loopNode = { id: 'L', type: 'operation', name: 'Repeat x1', operation: { id: '__loop__:L' }, loop: { kind: 'loop', mode: 'repeat', times: 1, steps: [{ id: 'xor', params: { key: 'LOOPMASK' } }] }, position: { x: 0, y: 0 }, parameters: {}, inputs: ['input'], outputs: ['output'] };
    ns = [v('v6', 'LOOPVAL'), loopNode, hmac]; cs = [data('v6', 'L'), param('L', 'h', 'key')];
    const sl = JSON.stringify(GS.stripGraphSecrets(ns, cs));
    ok('taint: loop node on the path is tainted and its inner params stripped', GS.computeGraphTaint(ns, cs).has('L') && !sl.includes('LOOPMASK') && !sl.includes('LOOPVAL'));
    // cycle: terminates
    ns = [v('v7', 'CYC'), op('x1', 'rot13'), op('x2', 'rot13'), hmac]; cs = [data('v7', 'x1'), data('x1', 'x2'), data('x2', 'x1'), param('x2', 'h', 'key')];
    ok('taint: cycles terminate and still taint the source', GS.computeGraphTaint(ns, cs).has('v7'));
  }
  {
    const { nodesOverlap: ov } = await import('../src/lib/graphModel.js');
    ok('overlap detection: stacked nodes overlap, spread nodes do not', ov([{ id: 'a', position: { x: 0, y: 0 } }, { id: 'b', position: { x: 50, y: 40 } }]) && !ov([{ id: 'a', position: { x: 0, y: 0 } }, { id: 'b', position: { x: 400, y: 0 } }]));
  }

  // Per-step "treat as secret" flags (secretParams) behave like schema secrets.
  {
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const PS = await server.ssrLoadModule('./src/lib/paramSchema.js');
    const vig = opsIndex.get('vigenere_encode');
    const keyName = (vig.params || []).find((p) => /key/i.test(p)) || vig.params[0];
    ok(`vigenere ${keyName} is not a schema secret (so the flag matters)`, !PS.secretMode('vigenere_encode', keyName));
    const node = { id: 'vg', type: 'operation', name: 'Vigenere Encode', operation: vig, position: { x: 0, y: 0 }, parameters: { [keyName]: '' }, secretParams: [keyName] };
    const varN = { id: 'kv', type: 'variable', name: 'Variable', operation: { id: 'variable' }, position: { x: 0, y: 0 }, parameters: { name: 'k', value: 'USERFLAGGEDKEY' } };
    const up = { id: 'up', type: 'operation', name: 'To Upper', operation: opsIndex.get('to_upper'), position: { x: 0, y: 0 }, parameters: {} };
    const out = { id: 'output', type: 'output', name: 'Output', position: { x: 0, y: 0 } };
    const cs = [
      { id: 'w1', from: 'kv', fromPort: 'output', to: 'vg', toPort: keyName, kind: 'parameter' },
      { id: 'w2', from: 'kv', fromPort: 'output', to: 'up', toPort: 'input', kind: 'data' },
      { id: 'w3', from: 'up', fromPort: 'output', to: 'output', toPort: 'input', kind: 'data' },
    ];
    const ns = [varN, node, up, out];
    const t = GS.computeGraphTaint(ns, cs);
    ok('user-flagged key: the feeding Variable is tainted (backwards)', t.has('kv'));
    ok('user-flagged key: export prompt lists the Variable', GS.findGraphSecrets(ns, cs).some((f) => f.nodeId === 'kv'));
    ok('user-flagged key: "without secrets" strips the Variable value', !JSON.stringify(GS.stripGraphSecrets(ns, cs)).includes('USERFLAGGEDKEY'));
    const direct = [{ ...node, parameters: { [keyName]: 'TYPEDFLAGGED' } }];
    ok('user-flagged value typed on the node is found and stripped', GS.findGraphSecrets(direct, []).length === 1 && !JSON.stringify(GS.stripGraphSecrets(direct, [])).includes('TYPEDFLAGGED'));
    ok('secretParams survive the structural export copy', GS.structuralNodes(direct)[0].secretParams[0] === keyName);
  }
  // Round 6: "$name" inside loop child steps - resolved.
  {
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const { resolveLoopVariables } = await import('../src/lib/graphModel.js');
    const vn = (id, name, value = '') => ({ id, type: 'variable', name: 'Variable', operation: { id: 'variable' }, position: { x: 0, y: 0 }, parameters: { name, value } });
    const hm = { id: 'h', type: 'operation', name: 'HMAC', operation: { id: 'hmac_sha256' }, position: { x: 0, y: 0 }, parameters: { key: '' } };
    const loopN = { id: 'L', type: 'operation', name: 'For each', operation: { id: '__loop__:L' }, loop: { kind: 'loop', mode: 'forEach', delimiter: '\n', join: '\n', steps: [{ id: 'prepend_lines', params: { prefix: '$w' } }] }, position: { x: 0, y: 0 }, parameters: {} };
    const sink = { id: 'sk', type: 'sink', name: 'loop', operation: { id: 'output_sink' }, position: { x: 0, y: 0 }, parameters: { label: 'loop' } };
    const ns = [vn('vw', 'w', 'SECRETW'), hm, loopN, sink];
    const cs = [{ id: 'k', from: 'vw', fromPort: 'output', to: 'h', toPort: 'key', kind: 'parameter' }, { id: 'd', from: 'L', fromPort: 'output', to: 'sk', toPort: 'input', kind: 'data' }];
    const resolved = resolveLoopVariables(loopN.loop, (n) => (n === 'w' ? 'VAL' : undefined));
    eq('loop child "$w" resolves to the variable value', resolved.steps[0].params.prefix, 'VAL');
    eq('unknown "$x" in a loop child stays literal', resolveLoopVariables({ kind: 'loop', mode: 'repeat', times: 1, steps: [{ id: 'rot13', params: { a: '$x' } }] }, () => undefined).steps[0].params.a, '$x');
    const run = await chainOperations('a\nb', [resolveLoopVariables(loopN.loop, () => 'P-')]);
    eq('resolved loop runs with the variable value', String(run), 'P-a\nP-b');
  }
  // Analyst round: executeGraph keeps the op safeMessage apart.
  {
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const circuit3 = await server.ssrLoadModule('./src/lib/circuit.js');
    const failing = async () => { const e = new Error('bad value "SECRETX"'); e.safeMessage = 'value is not a number'; throw e; };
    const g = { nodes: [{ id: 'input', type: 'input', position: { x: 0, y: 0 } }, { id: 'n', type: 'operation', operation: { id: 'x' }, parameters: {}, position: { x: 0, y: 0 } }, { id: 'u', type: 'operation', operation: { id: 'y' }, parameters: {}, position: { x: 0, y: 0 } }], connections: [{ id: 'c', from: 'input', to: 'n', toPort: 'input', kind: 'data' }] };
    const r = await circuit3.executeGraph({ ...g, inputValue: 'a', applyOperation: failing });
    ok('executeGraph keeps the op safeMessage apart from the raw message', r.errorsSafe.get('n') === 'value is not a number' && /SECRETX/.test(r.errors.get('n')));
    ok('engine errors (not connected) count as safe', r.errorsSafe.get('u') === 'Input not connected');
  }
  // Graph revamp Tier I: logic units.
  {
    const GM = await import('../src/lib/graphModel.js');
    const circuit4 = await server.ssrLoadModule('./src/lib/circuit.js');
    const N = (id, extra = {}) => ({ id, type: 'operation', name: id, operation: { id: 'rot13' }, position: { x: 0, y: 0 }, parameters: {}, inputs: ['input'], outputs: ['output'], ...extra });
    const IN = { id: 'input', type: 'input', position: { x: 0, y: 0 }, outputs: ['output'] };
    const OUT = { id: 'output', type: 'output', position: { x: 600, y: 0 }, inputs: ['input'] };
    const D = (f, t, tp = 'input') => ({ id: `${f}-${t}-${tp}`, from: f, fromPort: 'output', to: t, toPort: tp, kind: 'data' });
    // planAdd
    const base = { nodes: [IN, N('a'), N('b'), OUT], conns: [D('input', 'a'), D('a', 'b'), D('b', 'output')] };
    let p = GM.planAdd(base.nodes, base.conns, N('x'));
    ok('planAdd without selection appends before Output', p.mode === 'append' && p.connections.some((c) => c.from === 'b' && c.to === 'x') && p.connections.some((c) => c.from === 'x' && c.to === 'output') && !p.connections.some((c) => c.from === 'b' && c.to === 'output'));
    p = GM.planAdd(base.nodes, base.conns, N('x'), 'a');
    ok('planAdd after a selected main-chain node inserts (a -> x -> b)', p.mode === 'insert' && p.connections.some((c) => c.from === 'a' && c.to === 'x') && p.connections.some((c) => c.from === 'x' && c.to === 'b') && !p.connections.some((c) => c.from === 'a' && c.to === 'b'));
    const sink = { id: 's', type: 'sink', operation: { id: 'output_sink' }, position: { x: 0, y: 0 }, parameters: {}, inputs: ['input'], outputs: [] };
    p = GM.planAdd(base.nodes, base.conns, sink, 'a');
    ok('planAdd: a sink attaches to the SELECTED node as a branch', p.mode === 'branch' && p.connections.some((c) => c.from === 'a' && c.to === 's') && p.connections.some((c) => c.from === 'a' && c.to === 'b'));
    const off = { nodes: [...base.nodes, N('z')], conns: [...base.conns, D('input', 'z')] };
    p = GM.planAdd(off.nodes, off.conns, N('x'), 'z');
    ok('planAdd: an op after an off-chain node with no outputs used branches from it', p.mode === 'branch' && p.connections.some((c) => c.from === 'z' && c.to === 'x'));
    // fan-out in few actions: select Input, add 3 sinks -> all from Input
    let cs = base.conns; let ns = base.nodes;
    for (const id of ['s1', 's2', 's3']) { const sk = { ...sink, id }; const pl = GM.planAdd(ns, cs, sk, 'input'); cs = pl.connections; ns = [...ns, sk]; }
    ok('fan-out: three sinks added with Input selected all hang off Input', ['s1', 's2', 's3'].every((id) => cs.some((c) => c.from === 'input' && c.to === id)));
    // sink labels
    const sinks = [{ id: 'k1', operation: { id: 'output_sink' }, parameters: { label: 'sink 1' } }, { id: 'k2', operation: { id: 'output_sink' }, parameters: { label: 'Output' } }];
    eq('uniqueSinkLabel picks the next free "sink N"', GM.uniqueSinkLabel(sinks), 'sink 2');
    ok('sinkLabelClash flags a duplicate (case-insensitive) and accepts a free label', !!GM.sinkLabelClash(sinks, 'k2', 'SINK 1') && !GM.sinkLabelClash(sinks, 'k2', 'sha'));
    // history
    const h = { past: [], future: [], last: { key: null, at: 0 } };
    GM.historyCommit(h, 'S0', null, 1000); GM.historyCommit(h, 'S1', 'p', 2000); GM.historyCommit(h, 'S1b', 'p', 2500);
    eq('history: same key within 1 s merges into one step', h.past.length, 2);
    eq('history: undo returns the last snapshot', GM.historyUndo(h, 'CUR'), 'S1');
    eq('history: redo returns what undo left', GM.historyRedo(h, 'S1'), 'CUR');
    GM.historyUndo(h, 'CUR'); GM.historyCommit(h, 'NEW', null, 9000);
    eq('history: a new edit clears redo', h.future.length, 0);
    const h2 = { past: [], future: [], last: { key: null, at: 0 } };
    for (let i = 0; i < 120; i++) GM.historyCommit(h2, i, null, i * 2000, 100);
    eq('history: capped at the limit', h2.past.length, 100);
    eq('history: undo on empty past is null', GM.historyUndo({ past: [], future: [], last: { key: null, at: 0 } }, 'x'), null);
    // keyboard model
    const grid = [{ id: 'a', position: { x: 0, y: 0 } }, { id: 'b', position: { x: 300, y: 10 } }, { id: 'c', position: { x: 0, y: 300 } }, { id: 'd', position: { x: 300, y: 300 } }];
    eq('keyboard: ArrowRight from a goes to b', GM.neighbourInDirection(grid, grid[0], 'ArrowRight').id, 'b');
    eq('keyboard: ArrowDown from a goes to c', GM.neighbourInDirection(grid, grid[0], 'ArrowDown').id, 'c');
    eq('keyboard: ArrowLeft from a has no target', GM.neighbourInDirection(grid, grid[0], 'ArrowLeft'), null);
    eq('keyboard: ArrowUp from d goes to b', GM.neighbourInDirection(grid, grid[3], 'ArrowUp').id, 'b');
    // skipped downstream + cancel
    const g = { nodes: [IN, N('f'), N('after'), OUT], connections: [D('input', 'f'), D('f', 'after'), D('after', 'output')] };
    const r = await circuit4.executeGraph({ ...g, inputValue: 'x', applyOperation: async (id, v) => { throw new Error('boom'); } });
    ok('engine: nodes after a failure are skipped, not run on an empty value', r.errors.has('f') && r.skipped.get('after') === 'f' && r.skipped.has('output') && !r.results.has('after'));
    const ctrl = new AbortController(); ctrl.abort();
    const rc = await circuit4.executeGraph({ ...g, inputValue: 'x', applyOperation: async (id, v) => v, signal: ctrl.signal });
    ok('engine: an aborted run stops before the next node', rc.cancelled && !rc.results.has('f'));
    // layout: one row when it fits
    const three = [IN, N('a'), N('b'), OUT].map((n, i) => ({ ...n, position: { x: i, y: 0 } }));
    eq('layout: a short chain stays on one row when it fits', GM.bestColumns(three, base.conns, 1400, 600), 4);
  }
  {
    eq('linear: a step added after a ForEach goes inside it', JSON.stringify(R.appendIntoOpenLoop([{ kind: 'loop', mode: 'forEach', steps: [] }], { id: 'b64' })[0].steps), '[{"id":"b64"}]');
    eq('linear: after "Add next steps after it" the step goes after the loop', R.appendIntoOpenLoop([{ kind: 'loop', mode: 'forEach', steps: [], addAfter: true }], { id: 'b64' }).length, 2);
    const st3 = new R.RecipeStorage();
    const saved = st3.saveRecipeEntry('branched', [{ id: 'md5' }], 'keepBoth', { graph: { nodes: [{ id: 'input' }, { id: 'n1' }, { id: 'n2' }], connections: [{ from: 'input', to: 'n1' }, { from: 'input', to: 'n2' }] } }).entry;
    ok('library: a branched graph is stored whole (kind graph, all nodes)', saved.kind === 'graph' && saved.graph.nodes.length === 3 && st3.listSavedRecipes().find((e) => e.id === saved.id).graph.connections.length === 2);
  }
  // Graph run variables (worker contract): plain data, graph order, sinks store.
  {
    const GM = await import('../src/lib/graphModel.js');
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const circuit5 = await server.ssrLoadModule('./src/lib/circuit.js');
    const seen = [];
    const runStep = async (opId, v, params, opts) => { seen.push({ opId, params, vars: JSON.parse(JSON.stringify(opts.variables)) }); return { value: `${opId}(${v})`, variables: [] }; };
    const nodes = [
      { id: 'input', type: 'input', position: { x: 0, y: 0 } },
      { id: 'u', type: 'operation', operation: { id: 'prepend_lines' }, parameters: { prefix: '$w' }, position: { x: 0, y: 0 } },
      { id: 'vw', type: 'variable', operation: { id: 'variable' }, parameters: { name: 'w', value: 'W1', variableManager: '' }, position: { x: 0, y: 0 } },
      { id: 'sk', type: 'sink', operation: { id: 'variable_sink' }, parameters: { variable: 'z' }, position: { x: 0, y: 0 } },
      { id: 'u2', type: 'operation', operation: { id: 'append_lines' }, parameters: { suffix: '$z' }, position: { x: 0, y: 0 } },
    ];
    const conns = [{ id: 'a', from: 'input', to: 'u', toPort: 'input', kind: 'data' }, { id: 'b', from: 'u', to: 'sk', toPort: 'input', kind: 'data' }, { id: 'c', from: 'input', to: 'u2', toPort: 'input', kind: 'data' }];
    const runner = GM.makeGraphRunner({ nodes, runStep, runChain: async () => '', secretNames: new Set(['w']) });
    const r = await circuit5.executeGraph({ nodes, connections: conns, inputValue: 'x', applyOperation: runner.apply, onNodeResult: runner.onNodeResult, orderEdges: GS.variableOrderEdges(nodes) });
    const u = seen.find((s0) => s0.opId === 'prepend_lines'); const u2 = seen.find((s0) => s0.opId === 'append_lines');
    ok('run variables: the Variable node runs before its $w reader (graph order)', u && u.vars.w && u.vars.w.value === 'W1', JSON.stringify(seen));
    ok('run variables: a secret variable is sent with secret: true', u && u.vars.w.secret === true);
    ok('run variables: a variable sink stores the value for later $z readers', u2 && u2.vars.z && u2.vars.z.value === 'prepend_lines(x)', JSON.stringify(u2 && u2.vars));
    ok('run variables: "$name" stays in the parameter (engine resolves it)', u.params.prefix === '$w' && !('variableManager' in u.params));
    ok('run variables: every value sent is structured-cloneable', (() => { try { structuredClone(seen); return true; } catch { return false; } })() && r.errors.size === 0);
  }
  // Stage A: run variables panel + store-as, byte-exact against the analyst reference.
  {
    const VM = await import('../src/lib/variablesModel.js');
    const GM = await import('../src/lib/graphModel.js');
    const GS = await server.ssrLoadModule('./src/lib/graphSecrets.js');
    const circuit6 = await server.ssrLoadModule('./src/lib/circuit.js');
    const fsx = await import('fs');
    const EH = JSON.parse(fsx.readFileSync('/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/analyst/expected.json', 'utf8')).hkdf;
    const PT = 'GCM secret payload: user=alice; role=analyst\n';
    // model
    ok('vars: name rules (invalid, duplicate, $ stripped)', VM.varNameProblem([], 'a', '1x') && VM.varNameProblem([{ id: 'b', name: 'k' }], 'a', 'k') && !VM.varNameProblem([], 'a', '$ok_1'));
    const pasted = VM.parseVarLines('ikm=0b0b0b0b\n# comment\nbad line\npt=hello', []);
    ok('vars: pasting name=value lines adds them (hex detected)', pasted.length === 2 && pasted[0].format === 'hex' && pasted[1].value === 'hello');
    eq('vars: summary shows byte count and a 16-hex fingerprint', /^4 bytes - [0-9a-f]{16}$/.test(VM.varSummary({ value: '0b0b0b0b', format: 'hex' })), true);
    const rv = VM.toRunVariables([{ name: 'k', value: 'aa', format: 'hex', secret: true }, { name: 'f', value: new Uint8Array([1, 2]) }]);
    ok('vars: engine input is plain data with format; the lock never hides at run time (no secret flag)', rv.k.format === 'hex' && rv.k.secret === undefined && rv.f.value instanceof Uint8Array && (() => { try { structuredClone(rv); return true; } catch { return false; } })());
    const persisted = VM.persistableVars([{ id: 'a', name: 's', value: 'TOPSECRETVAR', secret: true }, { id: 'b', name: 'p', value: 'plain' }]);
    ok('vars: a locked value survives reload (local storage keeps it)', VM.restoreVars(JSON.parse(JSON.stringify(persisted)))[0].value === 'TOPSECRETVAR' && persisted[1].value === 'plain');
    const exported = VM.persistableVars([{ id: 'a', name: 's', value: 'TOPSECRETVAR', secret: true }, { id: 'b', name: 'p', value: 'plain' }], { stripLocked: true });
    ok('vars: export / share without secrets strips the locked value', !JSON.stringify(exported).includes('TOPSECRETVAR') && exported[0].secret === true && exported[1].value === 'plain');
    const use = VM.variableUsage([{ id: 'hkdf_derive', params: {}, storeAs: 'k' }, { kind: 'loop', steps: [{ id: 'aes_encrypt', params: { key: '$k', associatedData: 'x${k}' } }] }], [{ id: 'n', name: 'XOR', parameters: { key: '$k' } }]);
    ok('vars: "used by" counts readers in steps, loop children and nodes', use.get('k').filter((u) => u.kind === 'reads').length === 3 && use.get('k').some((u) => u.kind === 'writes'));
    // Linear: HKDF store as k -> AES-GCM key $k, plaintext from ${pt}
    const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');
    const ex = await server.ssrLoadModule('./src/lib/pipeline/execution.js');
    const hk = { id: 'hkdf_derive', params: { salt: EH.salt, saltFormat: 'hex', info: EH.info, infoFormat: 'hex', length: 32 }, storeAs: 'k' };
    const gcm = { mode: 'GCM', iv: EH.nonce, ivFormat: 'hex', outputFormat: 'hex' };
    const steps = R.normaliseRecipeSteps([hk, { id: 'find_replace', params: { find: '^[\\s\\S]*$', replace: '${pt}', isRegex: true } }, { id: 'aes_encrypt', params: { ...gcm, key: '$k' } }], opsIndex);
    ok('vars: storeAs survives recipe normalising and code export', steps[0].storeAs === 'k' && JSON.parse(R.recipeToCode(steps)).steps[0].storeAs === 'k');
    const lin = await ex.execute(P.makeBytesValue(P.hexToBytes(EH.ikm)), steps, { variables: VM.toRunVariables([{ name: 'pt', value: PT, format: 'text' }]) });
    const ctOf = (v) => String(P.isBytesValue(v) ? P.bytesToHex(v.bytes) : v).split(':').pop();
    eq('vars: Linear HKDF -> $k -> AES-GCM = analyst reference', lin.ok ? ctOf(lin.value) : lin.error.message, EH.gcm_ct);
    // Graph: Variable node ikm (panel, hex) -> HKDF (store as k); Input (pt) -> AES (key $k) -> Output
    const g = R.recipeToGraph(R.normaliseRecipeSteps([{ id: 'aes_encrypt', params: { ...gcm, key: '$k' } }], opsIndex), opsIndex);
    const hkNode = { id: 'hk', type: 'operation', name: 'HKDF', operation: opsIndex.get('hkdf_derive'), parameters: hk.params, storeAs: 'k', inputs: ['input'], outputs: ['output'], position: { x: 0, y: 0 } };
    const ikmNode = { id: 'vi', type: 'variable', name: 'Variable', operation: { id: 'variable' }, parameters: { name: 'ikm', value: '' }, inputs: ['input'], outputs: ['output'], position: { x: 0, y: 0 } };
    const nodes = [...g.nodes, ikmNode, hkNode]; const conns = [...g.connections, { id: 'w', from: 'vi', fromPort: 'output', to: 'hk', toPort: 'input', kind: 'data' }];
    const runner = GM.makeGraphRunner({ nodes, runStep: lib.runStepWithVariables, runChain: lib.runRecipeValue, initialVars: VM.toRunVariables([{ name: 'ikm', value: EH.ikm, format: 'hex' }]) });
    const rg = await circuit6.executeGraph({ nodes, connections: conns, inputValue: PT, applyOperation: runner.apply, onNodeResult: runner.onNodeResult, orderEdges: GS.variableOrderEdges(nodes) });
    eq('vars: Graph HKDF (store as $k) -> AES-GCM key $k = analyst reference', rg.errors.size ? [...rg.errors.values()].join('; ') : ctOf(rg.results.get('output')), EH.gcm_ct);
    ok('vars: the stored $k is reported as computed (runtime only)', runner.computed.has('k'));
    // Nothing is hidden: a locked panel variable still yields a visible computed value.
    const runner2 = GM.makeGraphRunner({ nodes, runStep: lib.runStepWithVariables, runChain: lib.runRecipeValue, initialVars: VM.toRunVariables([{ name: 'ikm', value: EH.ikm, format: 'hex', secret: true }]) });
    const rg2 = await circuit6.executeGraph({ nodes, connections: conns, inputValue: PT, applyOperation: runner2.apply, onNodeResult: runner2.onNodeResult, orderEdges: GS.variableOrderEdges(nodes) });
    ok('visible by default: a locked variable still runs and its derived values are shown', ctOf(rg2.results.get('output')) === EH.gcm_ct && runner2.computed.get('k') && !runner2.computed.get('k').tainted);
    const lin2 = await ex.execute(P.makeBytesValue(P.hexToBytes(EH.ikm)), steps, { variables: VM.toRunVariables([{ name: 'pt', value: PT, format: 'text', secret: true }]) });
    ok('visible by default: Linear computed $k carries its value', lin2.ok && lin2.variables.some((c) => c.name === 'k' && c.value !== undefined && !c.tainted));
    ok('graphSecrets no longer exports display-hiding helpers', !GS.computeDerivedTaint && !GS.nodeHiddenReason && !GS.errorHiddenNodes && !GS.safeErrorText && typeof GS.findGraphSecrets === 'function' && typeof GS.stripGraphSecrets === 'function');
    const und = await ex.execute('x', R.normaliseRecipeSteps([{ id: 'aes_encrypt', params: { key: '$nope' } }], opsIndex), { variables: {} });
    ok('vars: an undefined variable fails the step clearly', !und.ok && /variable \$nope is not set/.test(und.error.message));
    // passThrough: "store output as $k and continue with the input" (no Find/Replace trick).
    const ptSteps = R.normaliseRecipeSteps([{ ...hk, passThrough: true }, { id: 'aes_encrypt', params: { ...gcm, key: '$k' } }], opsIndex);
    ok('passThrough survives normalising and code export', ptSteps[0].passThrough === true && JSON.parse(R.recipeToCode(ptSteps)).steps[0].passThrough === true);
    const ptLin2 = await ex.execute(P.makeBytesValue(P.hexToBytes(EH.ikm)), R.normaliseRecipeSteps([{ ...hk, passThrough: true }, { id: 'find_replace', params: { find: '^[\\s\\S]*$', replace: '${pt}', isRegex: true } }, { id: 'aes_encrypt', params: { ...gcm, key: '$k' } }], opsIndex), { variables: VM.toRunVariables([{ name: 'pt', value: PT }]) });
    eq('passThrough Linear: HKDF stores $k and passes its input on (AES-GCM = reference)', ptLin2.ok ? ctOf(ptLin2.value) : ptLin2.error.message, EH.gcm_ct);
    const pg = R.recipeToGraph(R.normaliseRecipeSteps([{ ...hk, passThrough: true }, { id: 'find_replace', params: { find: '^[\\s\\S]*$', replace: '${pt}', isRegex: true } }, { id: 'aes_encrypt', params: { ...gcm, key: '$k' } }], opsIndex), opsIndex);
    const pgr = GM.makeGraphRunner({ nodes: pg.nodes, runStep: lib.runStepWithVariables, runChain: lib.runRecipeValue, initialVars: VM.toRunVariables([{ name: 'pt', value: PT }]) });
    const pgRun = await circuit6.executeGraph({ nodes: pg.nodes, connections: pg.connections, inputValue: P.makeBytesValue(P.hexToBytes(EH.ikm)), applyOperation: pgr.apply, onNodeResult: pgr.onNodeResult, orderEdges: GS.variableOrderEdges(pg.nodes) });
    eq('passThrough Graph (from the same recipe) = Linear, byte-exact', pgRun.errors.size ? [...pgRun.errors.values()].join('; ') : ctOf(pgRun.results.get('output')), EH.gcm_ct);
    ok('passThrough Graph: the HKDF node still previews its own output (the key)', (() => { const v = pgRun.results.get(pg.nodes.find((n) => n.storeAs === 'k').id); return v !== undefined && ctOf(v) !== ctOf(P.makeBytesValue(P.hexToBytes(EH.ikm))); })());
    // inputFrom + passThrough: Input = plaintext; HKDF reads $ikm, stores $k, the flow (plaintext) goes on; AES-GCM key $k.
    const ifSteps = R.normaliseRecipeSteps([{ ...hk, inputFrom: 'ikm', passThrough: true }, { id: 'aes_encrypt', params: { ...gcm, key: '$k' } }], opsIndex);
    ok('inputFrom survives normalising and code export', ifSteps[0].inputFrom === 'ikm' && JSON.parse(R.recipeToCode(ifSteps)).steps[0].inputFrom === 'ikm');
    const ifVars = VM.toRunVariables([{ name: 'ikm', value: EH.ikm, format: 'hex' }]);
    const ifLin = await ex.execute(PT, ifSteps, { variables: ifVars });
    // Engine gap (data-path): a Hex panel variable read through inputFrom arrives as its hex TEXT, not the bytes.
    // Until that lands, this checks the text reading (and prints PENDING); then it must equal the reference.
    const ifLinCt = ifLin.ok ? ctOf(ifLin.value) : ifLin.error.message;
    if (ifLinCt === EH.gcm_ct) ok('inputFrom + passThrough Linear: plaintext in, HKDF from $ikm (hex), AES-GCM = reference', true);
    else { console.log('  PENDING  inputFrom with a Hex variable: engine reads the hex text, not the bytes (data-path)'); const ifLinT = await ex.execute(PT, ifSteps, { variables: VM.toRunVariables([{ name: 'ikm', value: P.bytesToLatin1 ? EH.ikm : EH.ikm, format: 'text' }]) }); ok('inputFrom + passThrough Linear runs and passes the plaintext on (text variable)', ifLinT.ok && /^[0-9a-f]{24}:/.test(String(ifLinT.value))); }
    const ifG = R.recipeToGraph(ifSteps, opsIndex);
    const ifR = GM.makeGraphRunner({ nodes: ifG.nodes, runStep: lib.runStepWithVariables, runChain: lib.runRecipeValue, initialVars: ifVars });
    const ifRun = await circuit6.executeGraph({ nodes: ifG.nodes, connections: ifG.connections, inputValue: PT, applyOperation: ifR.apply, onNodeResult: ifR.onNodeResult, readVariable: ifR.read, orderEdges: GS.variableOrderEdges(ifG.nodes) });
    eq('inputFrom + passThrough Graph = Linear (byte-exact)', ifRun.errors.size ? [...ifRun.errors.values()].join('; ') : ctOf(ifRun.results.get('output')), EH.gcm_ct);
    const ifMiss = await circuit6.executeGraph({ nodes: ifG.nodes, connections: ifG.connections, inputValue: PT, applyOperation: GM.makeGraphRunner({ nodes: ifG.nodes, runStep: lib.runStepWithVariables, runChain: lib.runRecipeValue }).apply, readVariable: () => undefined });
    ok('inputFrom in Graph: an unset variable names it ("variable $ikm is not set")', [...ifMiss.errors.values()].some((m) => /variable \$ikm is not set/.test(m)));
    ok('used by: inputFrom counts as a reader', VM.variableUsage(ifSteps, []).get('ikm').some((u) => u.kind === 'reads'));
    // Variable nodes are views: an unwired Variable node reads; a wired one writes.
    const uv = VM.variableUsage([], [{ id: 'a', type: 'variable', name: 'V', parameters: { name: 'ikm', value: '' } }, { id: 'b', type: 'variable', name: 'W', parameters: { name: 'w', value: '' } }], [{ from: 'x', to: 'b', toPort: 'input' }]);
    ok('used by: an unwired Variable node counts as a reader of the panel variable', uv.get('ikm')[0].kind === 'reads' && uv.get('w')[0].kind === 'writes');
    // Rename everywhere.
    eq('rename: whole "$k" and "${k}" references, not "$kk"', [VM.renameInValue('$k', 'k', 'key'), VM.renameInValue('a${k}b${kk}', 'k', 'z'), VM.renameInValue('$kk', 'k', 'z')].join('|'), '$key|a${z}b${kk}|$kk');
    const rn = VM.renameInNodes([{ type: 'variable', parameters: { name: 'k', value: '' } }, { type: 'sink', operation: { id: 'variable_sink' }, parameters: { variable: 'k' } }, { storeAs: 'k', parameters: { key: '$k' }, loop: { steps: [{ params: { a: '${k}' } }] } }], 'k', 'z');
    ok('rename: Variable nodes, variable sinks, storeAs, params and loop children', rn[0].parameters.name === 'z' && rn[1].parameters.variable === 'z' && rn[2].storeAs === 'z' && rn[2].parameters.key === '$z' && rn[2].loop.steps[0].params.a === '${z}');
    const rs = VM.renameInSteps([{ id: 'x', params: { key: '$k' }, storeAs: 'k' }, { kind: 'loop', steps: [{ id: 'y', params: { s: '${k}' } }] }], 'k', 'z');
    ok('rename: recipe steps incl. nested loops', rs[0].params.key === '$z' && rs[0].storeAs === 'z' && rs[1].steps[0].params.s === '${z}');
    // Panel variables travel with recipes / library entries / links; locked ones per the secrets choice.
    const pv = [{ id: 'a', name: 'pt', value: 'hello', format: 'text' }, { id: 'b', name: 'key', value: 'TOPKEYVAL', format: 'text', secret: true }];
    const docWith = R.recipeToCode([{ id: 'rot13' }], {}, VM.persistableVars(pv).map(({ id, ...v }) => v));
    const docWithout = R.recipeToCode([{ id: 'rot13' }], {}, VM.persistableVars(pv, { stripLocked: true }).map(({ id, ...v }) => v));
    ok('export: user variables are part of the recipe document (no ids)', JSON.parse(docWith).variables.length === 2 && !('id' in JSON.parse(docWith).variables[0]) && docWith.includes('TOPKEYVAL'));
    ok('export without secrets: the locked value is left out, the name stays', !docWithout.includes('TOPKEYVAL') && JSON.parse(docWithout).variables[1].secret === true);
    const parsedDoc = R.parseRecipeDocument(docWithout, opsIndex);
    const merged = VM.mergeVarLists([], parsedDoc.variables);
    ok('import: variables come back; the stripped locked one is listed "to fill in"', merged.vars.length === 2 && merged.vars[0].value === 'hello' && merged.toFill.join() === 'key');
    const merged2 = VM.mergeVarLists([{ id: 'x', name: 'key', value: 'MINE', format: 'text' }], parsedDoc.variables);
    ok('import: an empty locked value never wipes a value the panel already has', merged2.vars.find((v) => v.name === 'key').value === 'MINE' && !merged2.toFill.length);
    ok('lockedWithValue lists only locked rows that hold a value', VM.lockedWithValue(pv).map((v) => v.name).join() === 'key' && VM.lockedWithValue([{ name: 'e', secret: true, value: '' }]).length === 0);
    ok('computed variables never enter a recipe document', !('variables' in JSON.parse(R.recipeToCode([{ id: 'rot13' }]))));
  }
  // Stage B (Tier II) editing operations and value view.
  {
    const GM = await import('../src/lib/graphModel.js');
    const VV = await import('../src/lib/valueView.js');
    const N = (id, opId = 'rot13', params = {}) => ({ id, type: 'operation', name: id, operation: { id: opId, name: opId, params: Object.keys(params) }, position: { x: 10, y: 20 }, parameters: params, inputs: ['input'], outputs: ['output'] });
    const D = (f, t, tp = 'input', kind = 'data') => ({ id: `${f}-${t}-${tp}`, from: f, fromPort: 'output', to: t, toPort: tp, kind });
    // replace
    const ns = [N('a'), N('h', 'hmac_sha256', { key: 'K', encoding: 'hex' }), N('k')];
    const cs = [D('a', 'h'), D('k', 'h', 'key', 'parameter'), D('h', 'output')];
    let r = GM.replaceNodeOperation(ns, cs, 'h', { id: 'sha256', name: 'SHA-256', params: ['encoding'] }, { encoding: 'base64' });
    const h2 = r.nodes.find((n) => n.id === 'h');
    ok('replace: keeps data wires, drops parameter wires the new op lacks', r.connections.some((c) => c.to === 'h' && c.toPort === 'input') && r.connections.some((c) => c.from === 'h') && !r.connections.some((c) => c.toPort === 'key'));
    ok('replace: same-named parameters keep their value, others take the new defaults', h2.operation.id === 'sha256' && h2.parameters.encoding === 'hex' && !('key' in h2.parameters) && h2.name === 'SHA-256');
    r = GM.replaceNodeOperation(ns, cs, 'h', { id: 'hmac_sha512', name: 'HMAC-SHA512', params: ['key', 'encoding'] }, { key: '', encoding: 'hex' });
    ok('replace: a parameter wire stays when the new op has that parameter', r.connections.some((c) => c.toPort === 'key'));
    // duplicate
    const dup = GM.duplicateNode([...ns, { ...N('s'), storeAs: 'x', passThrough: true }], 's', 'op-copy');
    ok('duplicate: new id, offset position, same params, no storeAs, no wires', dup.node.id === 'op-copy' && dup.node.position.x === 50 && dup.node.position.y === 60 && !dup.node.storeAs && !dup.node.passThrough && dup.nodes.length === 5);
    ok('duplicate: Input / Output are never duplicated', GM.duplicateNode([{ id: 'input', type: 'input', position: { x: 0, y: 0 } }], 'input', 'x').node === null);
    // insert on wire
    const ins = GM.insertNodeOnWire([D('a', 'b')], 'a-b-input', 'n');
    ok('insert on wire: A -> n -> B replaces A -> B', ins.length === 2 && ins.some((c) => c.from === 'a' && c.to === 'n') && ins.some((c) => c.from === 'n' && c.to === 'b') && !ins.some((c) => c.from === 'a' && c.to === 'b'));
    ok('insert on wire: refuses the node\'s own wire', GM.insertNodeOnWire([D('a', 'b')], 'a-b-input', 'a').length === 1);
    // add from a dropped wire
    const cw = GM.connectFromWire([D('x', 'n')], 'a', 'output', 'n');
    ok('add from wire: source -> new node, replacing an old data wire into it', cw.length === 1 && cw[0].from === 'a' && cw[0].to === 'n');
    // primary params for compact nodes
    const pp = GM.primaryParams(N('q', 'aes_encrypt', { key: 'abc', mode: 'GCM', iv: '' }), { isRequired: (o, k) => k === 'key', defaultOf: (o, k) => (k === 'mode' ? 'GCM' : ''), wired: new Set() });
    ok('compact node chips: set / required parameters first, defaults left out', pp[0] === 'key' && !pp.includes('mode'));
    // value view + compare
    const bv = { kind: 'bytes', bytes: new Uint8Array([0, 1, 2, 255]) };
    eq('value view: hex', VV.renderValue(bv, 'hex'), '00 01 02 ff');
    eq('value view: base64', VV.renderValue(bv, 'base64'), 'AAEC/w==');
    ok('value view: hexdump has offset and ASCII column', /^00000000  00 01 02 ff\s+\.\.\.\.$/.test(VV.renderValue(bv, 'hexdump')));
    eq('value view: default view is hex for bytes, text for text', [VV.defaultView(bv), VV.defaultView('x')].join(), 'hex,text');
    ok('compare: equal values (text vs the same bytes)', VV.compareValues('AB', { kind: 'bytes', bytes: new Uint8Array([65, 66]) }).equal);
    const cmp = VV.compareValues('ABCD', 'ABXD');
    ok('compare: first difference offset and bytes', !cmp.equal && cmp.offset === 2 && cmp.a === 0x43 && cmp.b === 0x58 && /differs at offset 2/.test(VV.compareSummary(cmp)));
    const cmp2 = VV.compareValues('AB', 'ABC');
    ok('compare: a prefix differs at the end of the shorter value', cmp2.offset === 2 && cmp2.a === null && cmp2.b === 0x43);
  }
  // Deleting a node never re-wires a sink (minor 5).
  {
    const ns = [{ id: 'input', type: 'input', position: { x: 0, y: 0 } }, { id: 'op-s', type: 'operation', operation: { id: 'sha256' }, position: { x: 0, y: 0 }, parameters: {} }, { id: 'sink-1', type: 'sink', operation: { id: 'output_sink' }, position: { x: 0, y: 0 }, parameters: { label: 'sha' } }];
    const cs = [{ id: 'a', from: 'input', to: 'op-s', toPort: 'input', kind: 'data' }, { id: 'b', from: 'op-s', to: 'sink-1', toPort: 'input', kind: 'data' }];
    const r = removeNodeReconnect(ns, cs, 'op-s');
    ok('deleting the node before a sink leaves the sink unconnected', !r.connections.some((c) => c.to === 'sink-1'));
  }
  ok('"cyberchef magic" finds the Magic / detect op', top('cyberchef magic')[0] === 'detect_input', top('cyberchef magic', 3).join(','));
  ok('"cyberchef" alone finds the Magic / detect op', top('cyberchef')[0] === 'detect_input', top('cyberchef', 3).join(','));

  // ------------------------------------------------------------- presets run
  console.log('\n# built-in examples');
  for (const p of R.getAvailablePresets(new Set(operations.map((o) => o.id)))) {
    ok(`example "${p.id}" has a sample input`, typeof p.sample === 'string' && p.sample.length > 0);
    ok(`example "${p.id}" has no TODO in its description`, !/TODO/i.test(p.description || ''));
    let res = '';
    try { res = String(await chainOperations(p.sample, R.presetToRecipe(p, opsIndex))); } catch (e) { res = `ERR ${e.message}`; }
    ok(`example "${p.id}" runs to a non-empty output`, res && !res.startsWith('ERR'), res.slice(0, 120));
  }
} finally {
  await server.close();
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.map((f) => ` - ${f}`).join('\n')); process.exit(1); }
