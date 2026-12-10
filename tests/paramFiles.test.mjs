// Parameter file attachments: the conversion used by the shared parameter field
// (src/components/ParamField.jsx -> fileToParamValue) feeding real operations
// end to end with binary files, plus the saved-recipe offload helpers.
//
//   - XOR with a binary key file (key -> hex, keyFormat switched to hex)
//   - RSA detached signature file (.sig, binary) -> rsaSignature (data URL)
//   - RSA DER key file (binary) -> rsaKey (base64, auto-detected)
//   - Ed25519 detached signature file (binary) -> ecSignature (hex)
//   - Diff / Hamming distance against a binary file (compare -> data URL)
//   - text-only parameters refuse binary files with a message
//   - large values: describeValue on a 5 MB attachment

import { createServer } from 'vite';
import { webcrypto, generateKeyPairSync, sign as nodeSign, randomBytes } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const { parameterDefinitions } = await server.ssrLoadModule('./src/lib/parameterDefinitions.js');
const PF = await server.ssrLoadModule('./src/components/ParamField.jsx');
const AS = await server.ssrLoadModule('./src/lib/attachmentStore.js');
const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}
const file = (bytes, name, type = '') => new File([bytes], name, { type });
const attach = (bytes, name, param, type) => PF.fileToParamValue(file(bytes, name, type), parameterDefinitions[param].file || 'auto');
const quiet = console.error;
console.error = () => {};

try {
  // ---- XOR with a binary key file ----------------------------------
  {
    const keyBytes = new Uint8Array([0x00, 0xff, 0x10, 0x80, 0x7f]);
    const res = await attach(keyBytes, 'xor.key', 'key');
    // attached binary files are bytes values end to end; the pipeline delivers them per the parameter's format control
    check('binary key file -> bytes value', res.binary && res.encoding === 'bytes' && res.value.kind === 'bytes' && Buffer.from(res.value.bytes).toString('hex') === '00ff10807f', JSON.stringify(res).slice(0, 200));
    check('bytes key reaches XOR as hex with Key format hex', JSON.stringify(P.adaptParamBytes({ id: 'xor' }, { key: res.value })) === JSON.stringify({ key: '00ff10807f', keyFormat: 'hex' }));
    check('key definition switches keyFormat', parameterDefinitions.key.fileFormatParam === 'keyFormat');
    const out = await applyOperation('xor', 'hello world', { key: res.value, outputFormat: 'hex' });
    const want = Buffer.from(Array.from(Buffer.from('hello world'), (b, i) => b ^ keyBytes[i % keyBytes.length])).toString('hex');
    check('XOR with attached binary key file matches reference', String(out).toLowerCase() === want, out);
    const txt = await attach(new TextEncoder().encode('secret'), 'pass.txt', 'key');
    check('text key file fills as text', !txt.binary && txt.value === 'secret');
  }

  // ---- RSA detached signature + DER key file -----------------------
  {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const msg = 'signed document';
    const sig = nodeSign('sha256', Buffer.from(msg), privateKey);
    const sigVal = await attach(sig, 'document.sig', 'rsaSignature', 'application/octet-stream');
    check('binary .sig file -> bytes; delivered as data URL with name', sigVal.value.kind === 'bytes' && P.adaptParamBytes({ id: 'rsa_pkcs1v15_verify' }, { rsaSignature: sigVal.value }).rsaSignature.startsWith('data:application/octet-stream;name=document.sig;base64,'));
    const derPub = publicKey.export({ type: 'spki', format: 'der' });
    const keyVal = await attach(derPub, 'pub.der', 'rsaKey');
    check('binary DER key file -> bytes; delivered as base64', keyVal.binary && keyVal.encoding === 'bytes' && P.adaptParamBytes({ id: 'rsa_pkcs1v15_verify' }, { rsaKey: keyVal.value }).rsaKey === derPub.toString('base64'));
    check('RSA verify with attached .sig and attached DER key', (await applyOperation('rsa_pkcs1v15_verify', msg, { rsaSignature: sigVal.value, rsaKey: keyVal.value })) === 'valid');
    const pemFile = await attach(new TextEncoder().encode(privateKey.export({ type: 'pkcs1', format: 'pem' })), 'key.pem', 'rsaKey');
    check('PEM key file fills as text (newlines kept)', !pemFile.binary && pemFile.value.includes('\n'));
    const s2 = await applyOperation('rsa_pss_sign', msg, { rsaKey: pemFile.value });
    check('PSS sign with attached PEM file, verify with attached DER', (await applyOperation('rsa_pss_verify', msg, { rsaSignature: s2, rsaKey: keyVal.value })) === 'valid');
  }

  // ---- Ed25519 detached signature file ------------------------------
  {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const msg = 'ed message';
    const sig = nodeSign(null, Buffer.from(msg), privateKey);
    const raw = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32);
    const sigVal = await attach(sig, 'msg.sig', 'ecSignature');
    const pkVal = await attach(raw, 'ed.pub', 'ed25519PublicKey');
    // signatures attach as data URLs now (the verify ops decode hex, base64 and data URLs)
    check('Ed25519 binary sig -> bytes value', sigVal.value.kind === 'bytes' && Buffer.from(sigVal.value.bytes).equals(sig));
    const out = await applyOperation('ed25519_verify', msg, { ecSignature: sigVal.value, ed25519PublicKey: pkVal.value });
    check('Ed25519 verify with attached binary signature + key files', /valid/i.test(out) && !/invalid/i.test(out), out);
  }

  // ---- Diff / Hamming against a binary file -------------------------
  {
    const a = randomBytes(40);
    const b = Buffer.from(a); b[20] ^= 0x01; b[33] ^= 0xff;
    const aUrl = `data:application/octet-stream;base64,${a.toString('base64')}`; // binary input as the app loads it
    const bVal = await attach(b, 'other.bin', 'compare');
    check('binary compare file -> bytes; delivered as data URL', bVal.value.kind === 'bytes' && P.adaptParamBytes({ id: 'hamming_distance' }, { compare: bVal.value }).compare.startsWith('data:'));
    const ham = String(await applyOperation('hamming_distance', aUrl, { compare: bVal.value }));
    check('Hamming distance counts differing bytes of two binary files', /\b2\b/.test(ham) && /\b9\b/.test(ham), ham);
    const diff = String(await applyOperation('diff_strings', aUrl, { compare: bVal.value }));
    check('Diff of two binary files compares hex dump lines', /^- 00000010 /m.test(diff) && /^\+ 00000010 /m.test(diff) && /^  00000000 /m.test(diff), diff);
    const tdiff = String(await applyOperation('diff_strings', 'a\nb', { compare: 'a\nc' }));
    check('Diff of text unchanged', tdiff === '  a\n- b\n+ c');
  }

  // ---- text-only parameters refuse binary ---------------------------
  {
    let msg = '';
    try { await attach(new Uint8Array([0, 1, 2, 3]), 'list.bin', 'wordlist'); } catch (e) { msg = e.message; }
    check('wordlist refuses a binary file with a message', /binary file; this parameter expects a text file/.test(msg), msg);
    const wl = await attach(new TextEncoder().encode('password\nletmein\n'), 'words.txt', 'wordlist');
    check('wordlist text file fills as text', wl.value === 'password\nletmein\n');
  }

  // ---- large attachments ---------------------------------------------
  {
    const big = randomBytes(5 * 1024 * 1024);
    const v = await attach(big, 'big.bin', 'compare');
    check('5 MB attachment kept as bytes with its name and size', v.value.kind === 'bytes' && v.value.name === 'big.bin' && v.value.bytes.length === big.length);
    check('5 MB attachment never becomes a giant string', typeof v.value !== 'string');
    const ids = AS.attachmentIds([{ id: 'x', params: { a: AS.ATTACHMENT_PREFIX + 'abc' } }, { kind: 'loop', steps: [{ id: 'y', params: { b: AS.ATTACHMENT_PREFIX + 'def' } }] }]);
    check('attachment markers found in nested steps', ids.join(',') === 'abc,def');
  }

  // ---- file modes declared ------------------------------------------
  {
    const want = { rsaKey: 'auto', rsaSignature: 'dataurl', key: 'hex', iv: 'hex', nonce: 'hex', pqSecretKey: 'auto', ed25519PrivateKey: 'auto', wordlist: 'text', jwtWordlist: 'text', pgpPublicKey: 'text', compare: 'dataurl', secondCiphertext: 'hex', cribText: 'text', keyAlphabet: 'text' };
    for (const [k, m] of Object.entries(want)) check(`file mode ${k} = ${m}`, parameterDefinitions[k] && parameterDefinitions[k].file === m, parameterDefinitions[k] && parameterDefinitions[k].file);
  }
} finally {
  console.error = quiet;
  console.log(`\nparamFiles.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
