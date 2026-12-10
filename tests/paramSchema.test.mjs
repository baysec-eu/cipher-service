// Parameter schema: every declared parameter has a definition, defaults are
// one source of truth (what the field shows = what is seeded = what runs),
// per-operation overrides for shared parameter ids, warnings for bad recipes,
// unique operation ids, showIf.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { operations, applyOperation, chainOperations } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');
const { codeToRecipe } = await server.ssrLoadModule('./src/lib/recipes.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}
const op = (id) => operations.find((o) => o.id === id);
const run = async (id, input, params) => { try { return String(await applyOperation(id, input, params)); } catch (e) { return 'THROW ' + e.message; } };
const quiet = console.error;
console.error = () => {};

try {
  // ---- catalogue integrity --------------------------------------------
  const ids = new Map();
  for (const o of operations) ids.set(o.id, (ids.get(o.id) || 0) + 1);
  const dups = [...ids].filter(([, n]) => n > 1).map(([k]) => k);
  check('operation ids are unique', dups.length === 0, dups.join(', '));
  const missing = [];
  for (const o of operations) for (const p of o.params || []) if (p !== 'variableManager' && !S.paramDef(o.id, p)) missing.push(`${o.id}.${p}`);
  check('every declared parameter has a definition', missing.length === 0, missing.slice(0, 20).join(', '));
  const noLabel = [];
  for (const o of operations) for (const p of o.params || []) { const d = S.paramDef(o.id, p); if (d && p !== 'variableManager' && !d.label) noLabel.push(`${o.id}.${p}`); }
  check('every parameter has a label', noLabel.length === 0, noLabel.slice(0, 20).join(', '));
  check('arithmetic byte shifts have their own ids', !!op('bit_shift_left') && op('shift_left').category === 'bitwise');

  // ---- defaults: seeded = shown = run ---------------------------------
  check('argon2 does not inherit the PBKDF2 iteration count', S.defaultParamsFor(op('argon2_hash')).iterations === 3);
  check('block cipher key starts empty with a size hint', S.defaultParamsFor(op('twofish_encrypt')).key === '' && /32\/48\/64 hex/.test(S.paramDef('twofish_encrypt', 'key').placeholder));
  const bx = S.defaultParamsFor(op('bitwise_xor'));
  check('bitwise_xor defaults are valid (key 00, hex)', bx.key === '00' && bx.keyType === 'hex');
  check('bitwise_xor runs with its seeded defaults', !/THROW|error/i.test(await run('bitwise_xor', 'abc', bx)));
  check('nosql_injection variant defaults to all (not argon2id)', S.defaultParamsFor(op('nosql_injection')).variant === 'all');
  check('nosql_injection produces output with defaults', (await run('nosql_injection', 'admin', S.defaultParamsFor(op('nosql_injection')))).length > 20);
  check('json_flatten delimiter defaults to "."', S.defaultParamsFor(op('json_flatten')).delimiter === '.');
  check('json_flatten works with its defaults', /"a\.b": 1/.test(await run('json_flatten', '{"a":{"b":1}}', S.defaultParamsFor(op('json_flatten')))));
  check('wc_op mode is its own select', S.paramDef('wc_op', 'mode').options.some((o) => o.value === 'lines'));
  check('shift_left positions is a number (not rotor letters)', S.paramDef('shift_left', 'positions').type === 'number' && S.paramDefault('shift_left', 'positions') === 1);
  // defaults apply only to ABSENT parameters; explicit '' / 0 / false win
  check('absent number -> default (pad_string length 32)', (await run('pad_string', 'x', {})).length === 32);
  check('explicit number wins (pad_string length 5)', (await run('pad_string', 'x', { length: 5 })) === '0000x');
  check('explicit empty string is passed through (resolve)', S.resolveParamValue('scrypt_derive', 'salt', '') === '');
  check('absent string -> default (resolve)', S.resolveParamValue('json_flatten', 'delimiter', undefined) === '.');
  check('explicit empty string not replaced (json_flatten)', S.resolveParamValue('json_flatten', 'delimiter', '') === '');
  check('explicit zero number not replaced', S.resolveParamValue('random_int', 'min', 0) === 0 && S.resolveParamValue('drop_chars', 'count', 0) === 0);
  check('absent boolean -> default true (replaceAll)', S.resolveParamValue('find_replace', 'replaceAll', undefined) === 'true');
  check('explicit false boolean wins', S.resolveParamValue('find_replace', 'replaceAll', false) === 'false' && S.resolveParamValue('encode_xxd', 'includeAscii', false) === false);
  check('absent select -> default', S.resolveParamValue('wc_op', 'mode', undefined) === 'all');
  check('explicit empty select passed through', S.resolveParamValue('wc_op', 'mode', '') === '');
  check('scrypt RFC 7914 vector with explicit empty salt', (await run('scrypt_derive', '', { salt: '', N: 16, r: 1, p: 1, keyLength: 64 })).startsWith('77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442'));
  check('omitted value runs the shown default (repeat_string 2)', (await run('repeat_string', 'ab', {})) === 'abab');
  // every seeded default set is accepted by the schema (no type errors)
  const bad = [];
  for (const o of operations) {
    const p = S.defaultParamsFor(o);
    // a required field seeded empty (e.g. ADD operand) is meant to report "is empty"
    for (const k of Object.keys(p)) { try { S.resolveParamValue(o.id, k, p[k]); } catch (e) { if (!(S.paramDef(o.id, k).required === true && p[k] === '')) bad.push(`${o.id}.${k}: ${e.message}`); } }
  }
  check('all seeded defaults pass type checks', bad.length === 0, bad.slice(0, 10).join(' | '));

  // ---- booleans ----------------------------------------------------------
  check('find_replace replaceAll true replaces all', (await run('find_replace', 'a-a-a', { find: 'a', replace: 'b', replaceAll: true })) === 'b-b-b');
  check('find_replace replaceAll false replaces the first only', (await run('find_replace', 'a-a-a', { find: 'a', replace: 'b', replaceAll: false })) === 'b-a-a');
  check('find_replace old flag name still honoured', (await run('find_replace', 'a-a-a', { find: 'a', replace: 'b', ['glob' + 'al']: 'false' })) === 'b-a-a');
  check('grep invert checkbox (boolean) works', (await run('grep', 'one\ntwo\nthree', { pattern: 'o', invert: true })) === 'three');
  check('grep count switch overrides numeric count', (await run('grep', 'one\ntwo', { pattern: 'o', count: true })) === '2 matches');
  check('encode_xxd boolean false hides the ASCII column', !/\./.test((await run('encode_xxd', 'hello', { includeAscii: false })).split('  ').slice(2).join('')));

  // ---- wrong values are visible -----------------------------------------
  const w1 = S.stepWarnings({ id: 'caesar', params: { shfit: 3 } }, op('caesar'));
  check('typo in a parameter name is reported with a suggestion', w1.some((w) => /unknown parameter "shfit".*"shift"/.test(w)), JSON.stringify(w1));
  const w2 = S.stepWarnings({ id: 'caesar', params: { shift: 'abc' } }, op('caesar'));
  check('non-numeric number is reported', w2.some((w) => /must be a number/.test(w)), JSON.stringify(w2));
  const w3 = S.stepWarnings({ id: 'no_such_op', params: {} }, undefined);
  check('unknown operation is reported', w3.some((w) => /unknown operation "no_such_op"/.test(w)));
  check('non-numeric number fails the run with the field name', /must be a number/.test(await run('caesar', 'abc', { shift: 'abc' })));
  const steps = codeToRecipe(JSON.stringify({ format: 'cipher-recipe', version: '2.0.0', steps: [{ id: 'no_such_op', params: {} }, { id: 'caesar', params: { shfit: 2 } }] }), null);
  check('Apply still loads every step (unknown op + typo)', steps.length === 2 && steps[1].params.shfit === 2);
  check('legacy rsa_encrypt params are not reported as unknown', S.stepWarnings({ id: 'rsa_encrypt', params: { key: 'x', outputFormat: 'hex' } }, op('rsa_encrypt')).length === 0);

  // ---- showIf -------------------------------------------------------------
  const vis = (mode) => op('rsa_attacks').params.filter((p) => S.isParamVisible('rsa_attacks', p, { rsaMode: mode }));
  check('RSA Attack Suite fermat shows only its fields', vis('fermat').join(',') === 'rsaMode,rsaN,rsaE,rsaC', vis('fermat').join(','));
  check('RSA Attack Suite hastad shows e, moduli, ciphertexts', vis('hastad').join(',') === 'rsaMode,rsaE,rsaModuli,rsaCts', vis('hastad').join(','));
  check('AES salt hidden until a KDF is chosen', !S.isParamVisible('aes_encrypt', 'salt', { keyDerivation: 'none' }) && S.isParamVisible('aes_encrypt', 'salt', { keyFormat: 'text', keyDerivation: 'pbkdf2' }));

  // ---- recipes from the guides still run (defaults now filled) ------------
  const fermat = await chainOperations('', [{ id: 'rsa_attacks', params: { rsaMode: 'fermat', rsaN: '1000036000099', rsaE: '65537' } }]);
  check('guide: RSA Fermat example unchanged', /d = 983264276609/.test(String(fermat)));
} finally {
  console.error = quiet;
  console.log(`\nparamSchema.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
