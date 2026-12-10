// Secret echo audit: no operation writes a secret parameter (key, password,
// passphrase, MAC key ...) into its output or its error message. Every op with
// a secret parameter is run with a distinctive marker in that parameter (a hex
// marker and a text marker) and the result is searched for the marker as raw
// text, lowercase hex of its UTF-8, base64 of its UTF-8 and, for the hex
// marker, base64 of the decoded bytes.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { operations, runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');
const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 400) : ''}`); }
}
const quiet = console.error;
console.error = () => {};
console.warn = () => {};

// Ops whose documented purpose is to output the secret itself.
const ALLOW = {
  // Builds "Authorization: Basic base64(user:password)" - the output IS the credential.
  http_basic_auth_encode: 'output is base64(user:password) by definition',
  // The forged kid is a SQLi whose UNION SELECT literally contains the attacker-known key.
  jwt_attack_kid_sql: 'the injected kid must contain the key it makes the verifier return',
};
// Params that are a payload being hidden (steg_embed / steg_audio_embed /
// steg_file_embed stegMessage), not a credential; the other secret params of
// those ops are still audited.
const PAYLOAD_PARAMS = new Set(['stegMessage']);

const SKIP_SLOW = /^(pgp_generate_keypair)$/; // RSA/ECC keygen; passphrase only encrypts the armored key

const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const INPUTS = ['Hello World secret audit 0123456789', '00112233445566778899aabbccddeeff', JWT];

let uniq = 0;
// Lengths that fit common key sizes (8/16/24/32 bytes) so length checks pass.
const hexMarker = (len) => ('c0ffee' + (0xa000000 + (++uniq)).toString(16).padStart(8, '0') + '5a'.repeat(40)).slice(0, len);
const textMarker = (len) => ('zqSECRETmk' + String(100000 + (++uniq)).slice(-6) + 'Qx'.repeat(20)).slice(0, len);
const VARIANTS = [[true, 32], [true, 64], [true, 16], [true, 48], [false, 16], [false, 32], [false, 8]];

function forms(m, isHex) {
  const u8 = Buffer.from(m, 'utf8');
  const out = [m, u8.toString('hex'), u8.toString('base64').replace(/=+$/, '')];
  if (isHex) {
    out.push(Buffer.from(m, 'hex').toString('base64').replace(/=+$/, ''));
    out.push(m.toUpperCase());
  }
  return out;
}

function texts(r) {
  const t = [];
  if (!r) return t;
  if (r.ok) {
    const v = r.value;
    t.push(P.valueToDisplayString(v));
    if (P.isBytesValue && P.isBytesValue(v)) {
      const b = Buffer.from(v.bytes);
      t.push(b.toString('latin1'), b.toString('hex'));
    }
  } else if (r.error) {
    t.push(String(r.error.message || ''), String(r.error.details || ''));
  }
  return t;
}

async function run(input, step) {
  const pr = runRecipe(input, [step], { sliceMs: Infinity });
  return Promise.race([pr, new Promise((res) => setTimeout(() => res(null), 20000))]);
}

const echoed = [];
let ran = 0;
try {
  for (const op of operations) {
    const secrets = (op.params || []).filter((p) => S.secretMode(op.id, p) && !PAYLOAD_PARAMS.has(p));
    if (!secrets.length || ALLOW[op.id] || SKIP_SLOW.test(op.id)) continue;
    for (const p of secrets) {
      for (const [isHex, len] of VARIANTS) {
        const m = isHex ? hexMarker(len) : textMarker(len);
        const fs = forms(m, isHex);
        for (const input of INPUTS) {
          const base = S.defaultParamsFor(op);
          const params = { ...base, [p]: m };
          let r;
          try { r = await run(input, { id: op.id, params }); } catch (e) { r = { ok: false, error: { message: e.message } }; }
          ran++;
          const hit = texts(r).find((t) => fs.some((f) => t.includes(f)));
          if (hit !== undefined) echoed.push(`${op.id}.${p} (${isHex ? 'hex' : 'text'} marker ${len}, input ${input.slice(0, 8)})`);
        }
      }
    }
  }
  // Round trips: encrypt with the marker key, then decrypt that output with it
  // (exercises the success path of every decryptor).
  const byId = new Map(operations.map((o) => [o.id, o]));
  for (const op of operations) {
    if (!/_encrypt$/.test(op.id) || ALLOW[op.id]) continue;
    const dec = byId.get(op.id.replace(/_encrypt$/, '_decrypt'));
    if (!dec) continue;
    const secrets = (op.params || []).filter((p) => S.secretMode(op.id, p) && S.paramDef(op.id, p).type !== 'key' && (dec.params || []).includes(p));
    for (const p of secrets) {
      for (const [isHex, len] of VARIANTS) {
        const m = isHex ? hexMarker(len) : textMarker(len);
        const fs = forms(m, isHex);
        const e = await run('round trip plaintext 42', { id: op.id, params: { ...S.defaultParamsFor(op), [p]: m } });
        ran++;
        if (texts(e).some((t) => fs.some((f) => t.includes(f)))) echoed.push(`${op.id}.${p} (round trip encrypt)`);
        if (!e || !e.ok) continue;
        const d = await run(e.value, { id: dec.id, params: { ...S.defaultParamsFor(dec), [p]: m } });
        ran++;
        if (texts(d).some((t) => fs.some((f) => t.includes(f)))) echoed.push(`${dec.id}.${p} (round trip decrypt)`);
      }
    }
  }
  check('no op echoes a secret parameter', echoed.length === 0, [...new Set(echoed.map((e) => e.split(" (")[0]))].join('\n  '));
  check('audit ran a meaningful number of cases', ran > 1500, ran);
  for (const [id, why] of Object.entries(ALLOW)) check(`allow-list entry ${id} is a real op with a reason`, operations.some((o) => o.id === id) && why.length > 10);

  // AEAD encryptors: a given key is not reported; a generated one is labelled.
  const k = '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f';
  for (const id of ['chacha20_poly1305_encrypt', 'xchacha20_poly1305_encrypt', 'aes_siv_encrypt', 'aes_gcm_siv_encrypt']) {
    const r = await run('hi', { id, params: { key: k } });
    const s = r && r.ok ? P.valueToDisplayString(r.value) : 'ERR ' + (r && r.error && r.error.message);
    check(`${id}: user key not in output`, r && r.ok && !s.includes(k) && /^Ciphertext: [0-9a-f]+/m.test(s), s);
  }
  for (const id of ['chacha20_poly1305_encrypt', 'xchacha20_poly1305_encrypt']) {
    const r = await run('hi', { id, params: { key: '' } });
    const s = r && r.ok ? P.valueToDisplayString(r.value) : '';
    const gk = /^Generated key: ([0-9a-f]{64})$/m.exec(s);
    check(`${id}: generated key labelled`, !!gk, s);
    if (gk) {
      const dec = id.replace('_encrypt', '_decrypt');
      const d = await runRecipe(s, [{ id: dec, params: { key: gk[1] } }], { sliceMs: Infinity });
      check(`${id}: report with generated key decrypts`, d.ok && P.valueToDisplayString(d.value) === 'hi', d.ok ? P.valueToDisplayString(d.value) : d.error.message);
    }
  }
  // Old report format (with a Key line) is still accepted by the decryptors.
  {
    const r = await run('old', { id: 'chacha20_poly1305_encrypt', params: { key: k, nonce: '070000004041424344454647' } });
    const s = P.valueToDisplayString(r.value) + `\nKey: ${k}`;
    const d = await runRecipe(s, [{ id: 'chacha20_poly1305_decrypt', params: { key: k } }], { sliceMs: Infinity });
    check('old report format with Key line decrypts', d.ok && P.valueToDisplayString(d.value) === 'old', d.ok ? P.valueToDisplayString(d.value) : d.error.message);
  }
} finally {
  console.error = quiet;
  await server.close();
}
console.log(`\nsecretEcho: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
