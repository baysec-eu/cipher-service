// ps_char_array_decode (outputs checked against pwsh 7), jwt_sign keeps the
// user's header / payload JSON byte for byte, xz / lzma Level changes the
// output (header dictionary size as xz -0 ... -9) and still decompresses
// (also with the local `xz -d` when present).

import { createServer } from 'vite';
import { webcrypto, createHmac } from 'crypto';
import { execFileSync } from 'child_process';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { applyOperation } = await server.ssrLoadModule('./src/lib/index.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 400) : ''}`); }
}
const run = async (id, input, params = {}) => { try { return String(await applyOperation(id, input, params)); } catch (e) { return 'THROW ' + e.message; } };
const b64u = (s) => Buffer.from(s).toString('base64url');

const quiet = console.error;
console.error = () => {};
try {
  // ---- PowerShell char arrays ---------------------------------------------
  const PS = [
    ["[char[]](72,101,108) -join ''", 'Hel'],
    ["[char[]]@(72,101,108,108,111) -join ''", 'Hello'],
    ['-join [char[]](72,101)', 'He'],
    ['-join ([char[]](72, 101))', 'He'],
    ['[char]72+[char]101', 'He'],
    ['([char]0x48)', 'H'],
    ['[string][char[]]@(72,101,108)', 'H e l'],
    ["[string]::Join('', [char[]](72,105))", 'Hi'],
    ['[string]::new([char[]](72,105))', 'Hi'],
    ['iex ([char[]](0x48,105) -join "")', 'iex (Hi)'],
    ["$x = 'He'+[char]108+[char](108)+'o'; Write-Host 'plain'", "$x = Hello; Write-Host 'plain'"],
    ['[CHAR]72 + [Char] 0x69', 'Hi'],
    ["'it''s '+[char]33", "it's !"],
    ["[char[]](70000) -join ''", "[char[]](70000) -join ''"],
    ['no match here [char] x', 'no match here [char] x'],
    ["Write-Host 'a' + 'b'", "Write-Host 'a' + 'b'"],
  ];
  for (const [inp, want] of PS) {
    const got = await run('ps_char_array_decode', inp);
    check(`ps_char_array_decode ${inp}`, got === want, got);
  }
  for (const s of ['Hello, World!', 'zażółć', "a'b\"c"]) {
    const enc = await run('ps_char_array', s);
    check(`ps_char_array -> ps_char_array_decode round trip ${s}`, (await run('ps_char_array_decode', enc)) === s);
  }

  // ---- jwt_sign keeps the supplied JSON --------------------------------------
  const hdr = '{"typ":"JWT","kid":"k1","alg":"HS256"}';
  const t = await run('jwt_sign', '{"sub":"1"}', { jwtSecret: 'secret', jwtHeader: hdr });
  const [h, p, sig] = t.split('.');
  check('jwt_sign header segment = base64url of the given header', h === b64u(hdr), Buffer.from(h, 'base64url').toString());
  check('jwt_sign payload segment = base64url of the given payload', p === b64u('{"sub":"1"}'));
  check('jwt_sign signature is HMAC-SHA256 over the segments', sig === createHmac('sha256', 'secret').update(`${h}.${p}`).digest('base64url'));
  const t2 = await run('jwt_sign', '{ "b": 1.0, "a": "\\u00e9" }', { jwtSecret: 'secret', jwtHeader: '{ "typ" : "JWT",\n "kid":"k 1", "alg":"HS512"}' });
  check('jwt_sign: whitespace removed, alg set in place', Buffer.from(t2.split('.')[0], 'base64url').toString() === '{"typ":"JWT","kid":"k 1","alg":"HS256"}');
  check('jwt_sign: payload spelling kept (1.0, \\u00e9)', Buffer.from(t2.split('.')[1], 'base64url').toString() === '{"b":1.0,"a":"\\u00e9"}');
  const t3 = await run('jwt_sign', '{}', { jwtSecret: 'secret', jwtAlgorithm: 'HS384', jwtHeader: '{"2":"x","1":"y"}' });
  check('jwt_sign: integer-like keys keep order, alg and typ appended', Buffer.from(t3.split('.')[0], 'base64url').toString() === '{"2":"x","1":"y","alg":"HS384","typ":"JWT"}');
  const t4 = await run('jwt_sign', '{}', { jwtSecret: 'secret', jwtHeader: '{"x":{"alg":"in"},"alg":"none"}' });
  check('jwt_sign: only the top-level alg is replaced', Buffer.from(t4.split('.')[0], 'base64url').toString() === '{"x":{"alg":"in"},"alg":"HS256","typ":"JWT"}');
  const t5 = await run('jwt_sign', '{"sub":"1"}', { jwtSecret: 'secret' });
  check('jwt_sign without header: default {"alg","typ"} order (jwt.io)', t5.split('.')[0] === b64u('{"alg":"HS256","typ":"JWT"}'));

  // ---- xz / lzma level --------------------------------------------------------
  let haveXz = false;
  try { execFileSync('xz', ['--version'], { stdio: 'pipe' }); haveXz = true; } catch { /* vectors only */ }
  const words = 'alpha beta gamma delta epsilon zeta eta theta iota kappa'.split(' ');
  let seed = 7;
  const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  let mixed = '';
  while (mixed.length < 100000) mixed += words[Math.floor(rnd() * words.length)] + (rnd() < 0.1 ? '\n' : ' ');
  const inputs = { repetitive: 'The quick brown fox jumps over the lazy dog. '.repeat(2300), mixed };
  // dictionary size xz writes for -0 / -1 / -6 / -9 (LZMA2 props byte, .lzma header)
  const XZ_DICT = { 0: 0x0c, 1: 0x10, 6: 0x16, 9: 0x1c };
  const LZMA_DICT = { 0: 1 << 18, 1: 1 << 20, 6: 1 << 23, 9: 1 << 26 };
  for (const [name, txt] of Object.entries(inputs)) {
    for (const op of ['xz_compress', 'lzma_compress']) {
      const outs = new Set();
      for (const l of [0, 1, 6, 9]) {
        const hex = await run(op, txt, { compressLevel: l });
        outs.add(hex);
        const buf = Buffer.from(hex, 'hex');
        if (op === 'xz_compress') check(`${op} ${name} level ${l}: dictionary props like xz -${l}`, buf.indexOf(Buffer.from([0x21, 0x01, XZ_DICT[l]]), 12) > 0);
        else check(`${op} ${name} level ${l}: header dictionary like lzma -${l}`, buf.readUInt32LE(1) === LZMA_DICT[l], buf.readUInt32LE(1));
        const back = await run(op.replace('compress', 'decompress'), hex, { compressInputFormat: 'hex', compressOutputFormat: 'text' });
        check(`${op} ${name} level ${l} decompresses`, back === txt);
        if (haveXz) {
          let sys = '';
          try { sys = execFileSync('xz', ['-dc', ...(op === 'lzma_compress' ? ['--format=lzma'] : [])], { input: buf, maxBuffer: 1 << 26 }).toString(); } catch (e) { sys = 'ERR ' + e.message; }
          check(`${op} ${name} level ${l}: xz -d accepts it`, sys === txt);
        }
      }
      check(`${op} ${name}: levels 0, 1, 6, 9 give different output`, outs.size === 4, outs.size);
    }
  }
} finally {
  console.error = quiet;
  console.log(`\nopFixes5.test.mjs: ${pass} passed, ${fail} failed`);
  await server.close();
  process.exit(fail ? 1 : 0);
}
