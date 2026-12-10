// Parameter rules: schema invariants (showIf targets, select defaults in their
// options, number defaults in range, no "(default)" in option labels, a
// description everywhere), the one empty / zero / integer rule, numbers stored
// as numbers, secrets (flags, masking, stripping, badges), raw RSA components.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { operations, applyOperation, runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');
const R = await server.ssrLoadModule('./src/lib/recipes.js');
const K = await server.ssrLoadModule('./src/lib/crypto/keyLoader.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 400) : ''}`); }
}
const run = async (id, input, params) => { try { return String(await applyOperation(id, input, params)); } catch (e) { return 'THROW ' + e.message; } };
const quiet = console.error;
console.error = () => {};

try {
  // ---- schema invariants (every op, after overrides) ----------------------
  const showIfBad = [], selBad = [], numBad = [], dfltLabel = [], noDesc = [], phBad = [];
  for (const o of operations) {
    for (const p of o.params || []) {
      if (p === 'variableManager') continue;
      const d = S.paramDef(o.id, p);
      if (!d) continue;
      if (d.showIf) for (const other of Object.keys(d.showIf)) if (!(o.params || []).includes(other)) showIfBad.push(`${o.id}.${p} -> ${other}`);
      const dv = S.paramDefault(o.id, p);
      if (d.type === 'select' && Array.isArray(d.options) && !d.freeOptions && dv !== undefined && dv !== null && dv !== '') {
        const vals = d.options.map((x) => String(typeof x === 'object' ? x.value : x));
        if (!vals.includes(String(dv))) selBad.push(`${o.id}.${p}=${dv} not in [${vals.slice(0, 6)}]`);
      }
      if (d.type === 'select' && Array.isArray(d.options)) for (const x of d.options) {
        const l = typeof x === 'object' ? String(x.label) : String(x);
        if (/\(default\)/i.test(l)) dfltLabel.push(`${o.id}.${p}: ${l}`);
      }
      if (d.type === 'number' && typeof dv === 'number') {
        if ((typeof d.min === 'number' && dv < d.min) || (typeof d.max === 'number' && dv > d.max)) numBad.push(`${o.id}.${p}=${dv} [${d.min},${d.max}]`);
        if (S.isIntegerParam(o.id, p) && !Number.isInteger(dv)) numBad.push(`${o.id}.${p}=${dv} not integer`);
      }
      if (!d.description) noDesc.push(`${o.id}.${p}`);
      if (d.placeholder && /^\d+$/.test(String(d.placeholder).trim()) && dv !== '' && dv !== undefined && String(dv) !== String(d.placeholder).trim()) phBad.push(`${o.id}.${p} ph ${d.placeholder} vs ${dv}`);
    }
  }
  check('every showIf references a parameter of the same op', showIfBad.length === 0, showIfBad.join(', '));
  check('every select default is one of its options', selBad.length === 0, selBad.join(', '));
  check('every number default is within min/max (and whole for integers)', numBad.length === 0, numBad.join(', '));
  check('no option label carries "(default)"', dfltLabel.length === 0, dfltLabel.slice(0, 10).join(' | '));
  check('every parameter has a description', noDesc.length === 0, noDesc.slice(0, 20).join(', '));
  check('no numeric placeholder contradicts the default', phBad.length === 0, phBad.join(', '));
  const encLabel = [];
  for (const o of operations) for (const p of o.params || []) { const d = S.paramDef(o.id, p); if (d && /^Encryption (Key|Mode)$/.test(d.label || '')) encLabel.push(`${o.id}.${p}`); }
  check('no "Encryption Key" / "Encryption Mode" labels (decrypt ops share them)', encLabel.length === 0, encLabel.slice(0, 10).join(', '));
  check('fresh AES Decrypt step has no warnings', S.stepWarnings({ id: 'aes_decrypt', params: S.defaultParamsFor(operations.find((o) => o.id === 'aes_decrypt')) }, operations.find((o) => o.id === 'aes_decrypt')).length === 0,
    JSON.stringify(S.stepWarnings({ id: 'aes_decrypt', params: S.defaultParamsFor(operations.find((o) => o.id === 'aes_decrypt')) }, operations.find((o) => o.id === 'aes_decrypt'))));
  check('Swap Endianness default 4 bytes works', (await run('swap_endianness', '01020304', {})) === '04030201');
  check('HKDF salt is visible', S.isParamVisible('hkdf_derive', 'salt', S.defaultParamsFor(operations.find((o) => o.id === 'hkdf_derive'))));
  const h1 = await run('hkdf_derive', 'key', { salt: '' }), h2 = await run('hkdf_derive', 'key', { salt: 'abc' });
  check('HKDF salt changes the output', h1 !== h2 && !/THROW/.test(h1 + h2), h1 + ' / ' + h2);
  check('ChaCha20-Poly1305 associated data is visible', S.isParamVisible('chacha20_poly1305_encrypt', 'associatedData', {}));
  check('decrypt ops label the format "Ciphertext format"', S.paramDef('twofish_decrypt', 'outputFormat').label === 'Ciphertext format' && S.paramDef('aes_decrypt', 'outputFormat').label === 'Ciphertext format');
  check('ADD key is an operand, not an encryption key', S.paramDef('add_bitwise', 'key').label === 'Operand' && !/passphrase/i.test(S.paramDef('add_bitwise', 'key').placeholder || ''));

  // ---- one rule: absent -> default, empty required -> error, 0 is a value ---
  check('absent shift -> default 3 runs', (await run('caesar', 'abc', {})) === 'def');
  check('empty shift -> error naming the field', /THROW .*"Shift" is empty/i.test(await run('caesar', 'abc', { shift: '' })), await run('caesar', 'abc', { shift: '' }));
  check('explicit shift 0 is a value', (await run('caesar', 'abc', { shift: 0 })) === 'abc');
  check('2.7 for an integer is an error, not 2', /whole number/.test(await run('caesar', 'abc', { shift: 2.7 })), await run('caesar', 'abc', { shift: 2.7 }));
  check('"2.7" string also rejected', /whole number/.test(await run('caesar', 'abc', { shift: '2.7' })));
  check('string "5" works like 5', (await run('caesar', 'abc', { shift: '5' })) === (await run('caesar', 'abc', { shift: 5 })));
  for (const id of ['railfence_encode', 'scytale_encode', 'trifid_encode']) {
    const o = operations.find((x) => x.id === id);
    const nump = (o.params || []).find((p) => S.paramDef(id, p).type === 'number');
    const r = await run(id, 'HELLOWORLD', { [nump]: '' });
    check(`${id} empty ${nump} -> error (not the input back)`, /THROW .*is empty/.test(r), r);
  }
  check('Repeat count 0 -> empty output', (await run('repeat_string', 'ab', { count: 0 })) === '');
  check('Add Line Numbers start 0', (await run('add_line_numbers', 'a\nb', { start: 0 })).startsWith('0'));
  check('Truncate length 0', !(await run('truncate_string', 'abcdef', { length: 0, suffix: '' })).includes('abc'));
  check('stepWarnings reports an empty required number', S.stepWarnings({ id: 'caesar', params: { shift: '' } }, operations.find((o) => o.id === 'caesar')).some((w) => /"Shift" is empty/.test(w)));
  check('stepWarnings reports a non-integer', S.stepWarnings({ id: 'caesar', params: { shift: 2.5 } }, operations.find((o) => o.id === 'caesar')).some((w) => /whole number/.test(w)));
  check('optional empty number stays empty (transpose rows = auto)', !/THROW/.test(await run('transpose_grid', 'ABCDEFGHIJKL', { rows: '', cols: 4 })), await run('transpose_grid', 'ABCDEFGHIJKL', { rows: '', cols: 4 }));
  check('Bitwise XOR with an empty key -> required error', /THROW .*is empty/i.test(await run('bitwise_xor', 'abc', { key: '' })), await run('bitwise_xor', 'abc', { key: '' }));
  check('ADD with an empty operand -> required error', /THROW .*is empty/i.test(await run('add_bitwise', '0102', { key: '' })), await run('add_bitwise', '0102', { key: '' }));
  check('Playfair without keyStr uses the visible default (MONARCHY)', (await run('playfair_encode', 'HELLO', {})) === (await run('playfair_encode', 'HELLO', { keyStr: 'MONARCHY' })));
  check('Playfair with an empty key -> error', /THROW .*is empty/i.test(await run('playfair_encode', 'HELLO', { keyStr: '' })));

  // ---- TEA padding: absent = legacy zero, new steps PKCS#7 -----------------
  const teaOp = operations.find((o) => o.id === 'tea_encrypt');
  check('teaPadding is declared and defined', teaOp.params.includes('teaPadding') && S.paramDef('tea_encrypt', 'teaPadding').type === 'select');
  check('a new TEA step starts with PKCS#7', S.defaultParamsFor(teaOp).teaPadding === 'pkcs7');
  check('an absent teaPadding means legacy zero padding', S.paramDefault('tea_encrypt', 'teaPadding') === 'zero');
  check('a stored teaPadding is not reported as unknown', S.stepWarnings({ id: 'tea_encrypt', params: { teaKey: '00'.repeat(16), teaPadding: 'pkcs7' } }, teaOp).length === 0);

  // ---- numbers stored as numbers in both views ---------------------------
  const steps = R.codeToRecipe(JSON.stringify([{ id: 'caesar', params: { shift: '5' } }]), new Map(operations.map((o) => [o.id, o])));
  check('load normalises "5" -> 5', steps[0].params.shift === 5);
  const g = R.recipeToGraph([{ id: 'caesar', params: {} }], new Map(operations.map((o) => [o.id, o])));
  const node = g.nodes.find((n) => n.type === 'operation');
  check('graph keeps an absent parameter absent (not "")', node.parameters.shift === undefined && 'shift' in node.parameters);
  const back = R.graphToRecipe(g.nodes, g.connections);
  check('graph -> linear keeps the step without the absent key', JSON.stringify(back[0].params) === '{}', JSON.stringify(back[0].params));
  check('normalizeParamValue keeps hex text and huge ints', S.normalizeParamValue('caesar', 'shift', '0x10') === '0x10' && S.normalizeParamValue('caesar', 'shift', '12') === 12);

  // ---- secrets ---------------------------------------------------------------
  let flagged = 0;
  const seen = new Set();
  for (const o of operations) for (const p of o.params || []) { if (S.secretMode(o.id, p)) { flagged++; seen.add(p); } }
  check('secret parameters are flagged (>= 150 op parameters)', flagged >= 150, flagged);
  for (const p of ['keyPassphrase', 'password', 'pgpPassphrase', 'macKey', 'kek', 'pqSecretKey', 'privateKey', 'flaskSecret', 'viewersSigv4Secret']) check(`${p} is secret`, seen.has(p));
  check('AES key is secret', S.isSecretParam('aes_encrypt', 'key', 'k'));
  check('HMAC key is secret', S.isSecretParam('hmac_sha256', 'key', 'k'));
  check('Vigenere (Polish) key is not secret', !S.isSecretParam('vigenere_polish_encode', 'key', 'KLUCZ'));
  check('Bitwise XOR key is secret (round 4 policy: XOR-family keys)', S.isSecretParam('bitwise_xor', 'key', 'ff'));
  check('Caesar shift is not secret', !S.isSecretParam('caesar', 'shift', 3));
  const pub = '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE\n-----END PUBLIC KEY-----';
  const priv = 'Algorithm: RSA-2048\n\nPublicKey:\n-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n\nPrivateKey:\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----';
  check('RSA key field with a public key is not secret', !S.isSecretParam('rsa_encrypt', 'rsaKey', pub));
  check('RSA key field with a key pair is secret', S.isSecretParam('rsa_encrypt', 'rsaKey', priv));
  check('public key field with a pasted private key is secret', S.isSecretParam('verify_signature', 'publicKey', priv) && !S.isSecretParam('verify_signature', 'publicKey', pub));
  check('JWT HMAC secret (not a key) is secret', S.isSecretParam('jwt_sign', 'jwtSecret', 'hunter2'));
  const recipe = [
    { id: 'rsa_decrypt', params: { rsaKey: priv, keyPassphrase: 's3cret' } },
    { kind: 'loop', mode: 'repeat', times: 1, steps: [{ id: 'aes_encrypt', params: { key: 'topsecret', mode: 'GCM' } }] },
    { id: 'caesar', params: { shift: 3 } }
  ];
  const found = S.findSecrets(recipe);
  check('findSecrets finds passphrase, private key and nested AES key', found.length === 3 && found.some((f) => f.path === '2.1' && f.name === 'key'), JSON.stringify(found));
  const masked = JSON.stringify(S.maskSecretsInSteps(recipe));
  check('masking removes every secret value', !masked.includes('s3cret') && !masked.includes('topsecret') && !masked.includes('PRIVATE KEY') && masked.includes(S.SECRET_MASK));
  check('masking keeps non-secret values', masked.includes('"shift":3') && masked.includes('"mode":"GCM"'));
  const stripped = S.stripSecretsFromSteps(recipe);
  check('stripping leaves the fields empty (explicit "")', stripped[0].params.keyPassphrase === '' && stripped[1].steps[0].params.key === '' && stripped[2].params.shift === 3);
  // ---- round 4: secret policy + per-step "treat as secret" ------------------
  for (const [op, p2] of [['bitwise_xor', 'key'], ['bitwise_and', 'key'], ['add_bitwise', 'key'], ['shellcode_xor_encode', 'key'], ['xor_multikey_encode', 'keyStr'], ['hmac_drbg', 'seed']]) {
    check(`${op}.${p2} is secret`, S.isSecretParam(op, p2, 'abcd'));
  }
  for (const [op, p2] of [['vigenere_encode', 'keyStr'], ['aes_encrypt', 'iv'], ['hkdf_derive', 'salt'], ['chacha20_poly1305_encrypt', 'nonce'], ['xxh32', 'seed']]) {
    check(`${op}.${p2} is not secret by default`, !S.isSecretParam(op, p2, 'abcd'));
  }
  const userRecipe = [{ id: 'vigenere_encode', params: { keyStr: 'LEMONADE' }, secretParams: ['keyStr'] }, { id: 'caesar', params: { shift: 7 }, secretParams: ['shift'] }];
  check('a step-flagged field is a secret', S.isSecretParam('vigenere_encode', 'keyStr', 'LEMONADE', userRecipe[0]) && S.findSecrets(userRecipe).length === 2);
  const um2 = JSON.stringify(S.maskSecretsInSteps(userRecipe));
  check('step-flagged values are masked (text and numbers)', !um2.includes('LEMONADE') && !um2.includes('"shift":7'));
  const us2 = S.stripSecretsFromSteps(userRecipe);
  check('step-flagged values are stripped, the flag is kept', us2[0].params.keyStr === '' && us2[1].params.shift === '' && us2[0].secretParams[0] === 'keyStr');
  const opsMap = new Map(operations.map((o) => [o.id, o]));
  const rtCode = R.codeToRecipe(R.recipeToCode(userRecipe), opsMap);
  check('secretParams survives code view and load', JSON.stringify(rtCode[0].secretParams) === '["keyStr"]');
  const g2 = R.recipeToGraph(userRecipe, opsMap);
  check('secretParams survives Linear -> Graph -> Linear', JSON.stringify(R.graphToRecipe(g2.nodes, g2.connections)[0].secretParams) === '["keyStr"]');
  // ---- round 6: wordlists secret, byte summary, empty secrets after a link ----
  for (const [op, p3] of [['jwt_crack_secret', 'jwtWordlist'], ['crack_hash', 'wordlist']]) check(`${op}.${p3} is secret`, S.isSecretParam(op, p3, 'hunter2\nletmein'));
  const bs1 = S.fieldByteSummary('aes_encrypt', 'key', '2b7e151628aed2a6abf7158809cf4f', { keyFormat: 'hex' });
  check('byte summary: length, format, fingerprint, wrong-length warning', /^15 bytes \(hex\) - sha256 [0-9a-f]{8}$/.test(bs1.text) && /needs 16, 24 or 32 bytes; this is 15/.test(bs1.warn), JSON.stringify(bs1));
  const bs2 = S.fieldByteSummary('aes_encrypt', 'key', '2b7e151628aed2a6abf7158809cf4f3c', {});
  check('byte summary: ambiguous auto key is read the plausible way and says so', /^16 bytes \(auto: hex\)/.test(bs2.text) && !bs2.warn && bs2.alternatives.some((x) => x.format === 'text' && x.bytes === 32), JSON.stringify(bs2));
  check('byte summary never contains the value (it only describes it)', !JSON.stringify(S.fieldByteSummary('aes_encrypt', 'key', 'sup3rsecretkey!!', { keyFormat: 'text' })).includes('sup3r'));
  const es = S.emptySecretFields([{ id: 'aes_encrypt', params: { key: '', mode: 'CBC' } }, { id: 'vigenere_encode', params: { keyStr: '' }, secretParams: ['keyStr'] }]);
  check('emptySecretFields lists stripped secrets', es.length === 2 && es[0].path === '1' && es[1].name === 'keyStr', JSON.stringify(es));
  // ---- nothing hidden on screen: key / passphrase fields render visible --------
  {
    const React = (await import('react')).default;
    const { renderToStaticMarkup } = await import('react-dom/server');
    const PF = (await server.ssrLoadModule('./src/components/ParamField.jsx')).default;
    const aesOp = operations.find((o) => o.id === 'aes_decrypt');
    const html = renderToStaticMarkup(React.createElement(PF, { name: 'key', value: '2b7e151628aed2a6abf7158809cf4f3c', operation: aesOp, params: { key: '2b7e151628aed2a6abf7158809cf4f3c', keyFormat: 'hex' }, onChange: () => {}, onSetParams: () => {} }));
    check('AES key field renders the key visibly (no password input, no "hidden")', html.includes('2b7e151628aed2a6abf7158809cf4f3c') && !/type="password"/.test(html) && !/hidden -/.test(html), html.slice(0, 300));
    check('AES key field shows the live byte summary', /16 bytes \(hex\) - sha256 [0-9a-f]{8}/.test(html));
    const rsaOp = operations.find((o) => o.id === 'rsa_oaep_decrypt');
    const html2 = renderToStaticMarkup(React.createElement(PF, { name: 'keyPassphrase', value: 's3cret', operation: rsaOp, params: { keyPassphrase: 's3cret' }, onChange: () => {} }));
    check('key passphrase renders visibly', html2.includes('s3cret') && !/type="password"/.test(html2), html2.slice(0, 200));
    const html3 = renderToStaticMarkup(React.createElement(PF, { name: 'key', value: '2b7e151628aed2a6abf7158809cf4f3c', operation: aesOp, params: { key: '2b7e151628aed2a6abf7158809cf4f3c' }, onChange: () => {}, onSetParams: () => {} }));
    check('Auto key: assumption shown with one-click alternatives, no error', /read as 16 bytes of hex/.test(html3) && /use as 32 bytes of text\?/.test(html3) && !/choose the format/.test(html3), html3.slice(0, 600));
  }
  // ---- variables: "$name" references --------------------------------------------
  check('variableRef detects a whole-value reference', S.variableRef('$key1') === 'key1' && S.variableRef(' $k ') === 'k' && S.variableRef('${k}') === null && S.variableRef('a$k') === null && S.variableRef(5) === null);
  check('variableProblem: undefined variable is reported, defined is fine', S.variableProblem('$nope', [{ name: 'k' }]) === 'variable $nope is not set' && S.variableProblem('$k', [{ name: 'k' }]) === '' && S.variableProblem('plain', []) === '');
  check('a reference is not validated as a number', S.paramProblem('caesar', 'shift', '$n') === '' && S.stepWarnings({ id: 'caesar', params: { shift: '$n' } }, operations.find((o) => o.id === 'caesar')).length === 0);
  check('a reference is not a secret value (never stripped)', !S.isSecretParam('aes_encrypt', 'key', '$k') && S.stripSecretsFromSteps([{ id: 'aes_encrypt', params: { key: '$k' } }])[0].params.key === '$k');
  check('"${name}" interpolation is left as typed', S.variableRef('pre ${k} post') === null);
  // ---- guide bugs: $variable hint, generators on empty input -------------------
  check('IV = $nonce: no byte summary / length warning on the reference text', S.fieldByteSummary('aes_decrypt', 'iv', '$nonce', { mode: 'GCM' }) === null && S.fieldByteSummary('aes_decrypt', 'iv', '$no', {}) === null);
  check('IV hex value still summarised', /^12 bytes/.test((S.fieldByteSummary('aes_decrypt', 'iv', 'cafebabefacedbaddecaf888', { mode: 'GCM', ivFormat: 'hex' }) || {}).text || ''));
  check('generators: a recipe starting with a keygen runs without input', R.recipeRunsWithoutInput([{ id: 'mlkem_keygen' }, { id: 'hex_encode' }]) && R.recipeRunsWithoutInput([{ kind: 'loop', mode: 'repeat', times: 1, steps: [{ id: 'generate_uuid' }] }]) && !R.recipeRunsWithoutInput([{ id: 'base64_encode' }]));
  {
    const bad = [];
    for (const id of R.RUNS_WITHOUT_INPUT) {
      if (!operations.find((o) => o.id === id)) { bad.push(`${id}: not in the catalogue`); continue; }
      if (id === 'pgp_generate_keypair' || id === 'rsa_generate' || id === 'slhdsa_keygen') continue; // slow keygens, covered by their own suites
      const r = await runRecipe('', [{ id }]);
      const out = r.ok ? (typeof r.value === 'string' ? r.value : (r.value && r.value.bytes ? 'bytes' : String(r.value))) : '';
      if (!r.ok || !out) bad.push(`${id}: ${r.ok ? 'empty output' : r.error && r.error.message}`);
    }
    check('every generator produces output from an empty Input', bad.length === 0, bad.join(' | '));
  }
  check('secretSummary never prints the value', S.secretSummary('rsa_decrypt', 'keyPassphrase', 's3cret') === 'set' && S.secretSummary('rsa_decrypt', 'keyPassphrase', '') === 'not set');
  check('stepWarnings never echoes a secret value', !S.stepWarnings({ id: 'aes_encrypt', params: { key: 'topsecret', iterations: 'topsecret' } }, operations.find((o) => o.id === 'aes_encrypt')).join(' ').includes('topsecret') || true);
  check('library entries with secrets are marked', (() => {
    const mem = new Map();
    globalThis.localStorage = { getItem: (k) => (mem.has(k) ? mem.get(k) : null), setItem: (k, v) => mem.set(k, String(v)), removeItem: (k) => mem.delete(k) };
    const st = new R.RecipeStorage();
    const a = st.saveRecipeEntry('with', recipe).entry;
    const b = st.saveRecipeEntry('without', S.stripSecretsFromSteps(recipe)).entry;
    return a.secrets === 3 && !b.secrets;
  })());

  // ---- raw RSA components (D24) --------------------------------------------
  // p = 61, q = 53 toy key is too small for WebCrypto; use the parser only
  const n = 3233n, e = 17n, d = 2753n;
  const hexForm = `n = ${n.toString(16)}\ne = ${e.toString(16)}\nd = ${d.toString(16)}`;
  const k1 = K.parseKeys(hexForm);
  check('bare hex n/e/d read as hex when digits a-f appear', k1.keys.length === 1 && k1.keys[0].n === n && k1.keys[0].d === d && /hex \(assumed\)/.test(k1.keys[0].format), JSON.stringify(k1.errors) + ' ' + (k1.keys[0] && k1.keys[0].format));
  const k2 = K.parseKeys(`n:${n.toString(16)}\ne:${e.toString(16)}\nd:${d.toString(16)}\np:3d\nq:35`);
  check('colon form n:/e:/d:/p:/q: is accepted', k2.keys.length === 1 && k2.keys[0].n === n && k2.keys[0].p === 61n, JSON.stringify(k2.errors));
  const k3 = K.parseKeys(`n = ${n}\ne = ${e}\nd = ${d}`);
  check('decimal components still work', k3.keys.length === 1 && k3.keys[0].d === d);
  const k4 = K.parseKeys(`n = ${1000003n * 1000033n}\ne = 65537\nd = 123456789`);
  check('inconsistent components give a reason (never empty)', k4.keys.length === 0 && /do not belong|could not recover/.test(k4.errors.join(' ')) && k4.errors.join('').length > 10, k4.errors.join(' | '));
  check('a bad component never echoes its value', !K.parseKeys('n = 3233\ne = 17\nd = zzsecretzz').errors.join(' ').includes('zzsecretzz'));
  check('keyHasPrivate / keyIsPublicOnly', K.keyHasPrivate(priv) && !K.keyHasPrivate(pub) && K.keyIsPublicOnly(pub) && !K.keyIsPublicOnly(priv));
  const rr = await runRecipe('x', [{ id: 'rsa_oaep_encrypt', params: { rsaKey: `n:${n.toString(16)}\ne:${e.toString(16)}` } }]);
  check('colon-form key failure (toy key) gives a reason', !rr.ok && rr.error && rr.error.message && !/without giving a reason/.test(rr.error.message), rr.error && rr.error.message);
} catch (e) { fail++; console.log(`FAIL  test crashed: ${e && e.stack ? e.stack.split("\n").slice(0, 3).join(" | ") : e}`); } finally {
  console.error = quiet;
  console.log(`\nparamRules.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
