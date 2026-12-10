// Number parameters: every one has explicit bounds; a value outside them is an
// error before the op runs (1e9 and -5 answer within 1 s); an explicit 0 either
// changes the output or is an error (allow-list with reasons); hidden (showIf)
// parameters are not sent to the op.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { operations, applyOperation } = await server.ssrLoadModule('./src/lib/index.js');
const S = await server.ssrLoadModule('./src/lib/paramSchema.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 600) : ''}`); }
}
const quiet = console.error;
console.error = () => {};
const INPUT = 'Hello World 12345 abcdef';
const timed = async (id, params, ms = 1000) => {
  const t0 = Date.now();
  let r;
  try { r = await Promise.race([applyOperation(id, INPUT, params).then((v) => { const t = v !== null && typeof v === 'object' && !(v instanceof Uint8Array) ? JSON.stringify(v) : String(v); return /^Error\b/.test(t) ? { err: t } : { ok: t }; }), new Promise((res) => setTimeout(() => res({ timeout: true }), ms + 4000))]); }
  catch (e) { r = { err: e.message }; }
  r.ms = Date.now() - t0;
  return r;
};

// 0 legitimately equals the default here for this generic input (reason)
const ZERO_OK = {
  'caesar_cyrillic.shift': 'Latin input is not shifted by a Cyrillic Caesar',
  'caesar_greek.shift': 'Latin input is not shifted by a Greek Caesar',
  'js_beautify.indentSize': 'input has no braces to indent',
  'expand_tabs.tabWidth': 'input has no tabs', 'unexpand_tabs.tabWidth': 'input has no tabs',
  'turkish_homoglyphs.substitutionRate': 'input has no letters the Turkish table maps',
  'crc.crcWidth': 'used only with the Custom preset (hidden otherwise)',
  'view_protobuf.viewersProtoPackedMax': 'input is not protobuf',
  'jwe_inspect.viewersJoseMaxIterations': 'input is not a JWE'
};
const ZERO_SKIP = /steg|image|audio|sstv|pcap|generate|random|keygen|uuid|now|rng|drbg|password_gen|nonce|sign|encrypt|wrap|bcrypt|argon|scrypt|crack|brute|attack|solve|piet|esolang|brainfuck|lzss|lzw|lzma|xz|compress|decompress/;

try {
  // ---- every number parameter has explicit bounds --------------------------
  const noBounds = [];
  const nums = [];
  for (const o of operations) for (const p of o.params || []) {
    const d = S.paramDef(o.id, p);
    if (!d || d.type !== 'number') continue;
    nums.push([o, p]);
    if (typeof d.min !== 'number' || typeof d.max !== 'number') noBounds.push(`${o.id}.${p}`);
  }
  check(`every number parameter has explicit min and max (${nums.length} parameters)`, noBounds.length === 0, noBounds.join(', '));
  const dOut = [];
  for (const [o, p] of nums) { const dv = S.paramDefault(o.id, p); if (dv !== '' && dv !== undefined && S.paramProblem(o.id, p, dv)) dOut.push(`${o.id}.${p}=${dv}`); }
  check('every number default is inside its bounds', dOut.length === 0, dOut.join(', '));

  // ---- 1e9 and -5: an error within 1 s (or, where -5 is allowed, done within 1 s)
  const slow = [], noErr = [];
  for (const [o, p] of nums) {
    const base = S.defaultParamsFor(o);
    for (const v of [1e9, -5]) {
      const { min, max } = S.paramBounds(o.id, p);
      const allowed = v >= min && v <= max;
      // a parameter hidden by the default settings is not sent; its bound is checked by the schema
      if (!S.isParamVisible(o.id, p, base)) { if (!allowed && !S.paramProblem(o.id, p, v)) noErr.push(`${o.id}.${p}=${v} (hidden)`); continue; }
      const r = await timed(o.id, { ...base, [p]: v });
      if (r.ms > 1000 || r.timeout) slow.push(`${o.id}.${p}=${v} ${r.ms} ms`);
      else if (!allowed && r.err === undefined) noErr.push(`${o.id}.${p}=${v}`);
    }
  }
  check('1e9 / -5 never take more than 1 s', slow.length === 0, slow.join(', '));
  check('1e9 / -5 outside the bounds are errors', noErr.length === 0, noErr.join(', '));
  check('out-of-range error names the field and the bound', /"Iterations" must be at least 1/.test(S.paramProblem('pbkdf2_derive', 'iterations', 0)));
  check('PBKDF2 iterations 0 does not run the default', /must be at least/.test((await timed('pbkdf2_derive', { iterations: 0 })).err || ''));

  // ---- explicit 0: different output or an error -------------------------------
  const same = [];
  let zeroTested = 0;
  for (const [o, p] of nums) {
    if (ZERO_SKIP.test(o.id)) continue;
    const dv = S.paramDefault(o.id, p);
    if (dv === undefined || dv === '' || Number(dv) === 0) continue;
    if (!S.isParamVisible(o.id, p, S.defaultParamsFor(o))) continue;
    const base = S.defaultParamsFor(o);
    const a = await timed(o.id, base), a2 = await timed(o.id, base);
    if (a.ok === undefined || a.ok !== a2.ok) continue;
    zeroTested++;
    const z = await timed(o.id, { ...base, [p]: 0 });
    if (z.ok !== undefined && z.ok === a.ok && !ZERO_OK[`${o.id}.${p}`]) same.push(`${o.id}.${p} (default ${dv})`);
  }
  check(`explicit 0 changes the output or is an error (${zeroTested} parameters compared)`, same.length === 0, same.join(', '));

  // ---- hidden parameters are not sent ------------------------------------------
  const k = '00112233445566778899aabbccddeeff';
  const enc = (params) => applyOperation('aes_encrypt', 'hello', { key: k, mode: 'CBC', iv: '000102030405060708090a0b0c0d0e0f', outputFormat: 'hex', ...params }).then(String);
  const plain = await enc({ keyFormat: 'hex' });
  const hiddenKdf = await enc({ keyFormat: 'hex', keyDerivation: 'pbkdf2', iterations: 1000, salt: 'x' });
  check('a hidden Key Derivation is not applied (key format hex)', plain === hiddenKdf);
  const w = S.stepWarnings({ id: 'aes_encrypt', params: { key: k, keyFormat: 'hex', keyDerivation: 'pbkdf2' } }, operations.find((o) => o.id === 'aes_encrypt'));
  check('a stored hidden value is reported as ignored', w.some((x) => /"Key Derivation" is ignored/.test(x)), JSON.stringify(w));
  const fresh = S.stepWarnings({ id: 'aes_encrypt', params: S.defaultParamsFor(operations.find((o) => o.id === 'aes_encrypt')) }, operations.find((o) => o.id === 'aes_encrypt'));
  check('a fresh step with hidden defaults has no "ignored" warning', !fresh.some((x) => /ignored/.test(x)), JSON.stringify(fresh));
} finally {
  console.error = quiet;
  console.log(`\nparamBounds.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
