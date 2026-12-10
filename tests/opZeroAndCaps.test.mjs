// Explicit 0 reaches the operation (it is never silently the default): where
// 0 is meaningful it changes the result, where it is invalid the op says so.
// Output guards: ops whose output grows with a numeric parameter refuse
// beyond a cap instead of hanging or silently clamping.

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');

// the schema bound ("must be at least / at most N") now answers before the op
// the schema bound ("must be at most") or the pipeline's memory estimate may answer before the op
const anyErr = (re, out) => re.test(out) || /" must be at (least|most) |would produce about .* MB \(memory limit/.test(out);
let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 300) : ''}`); }
}
const quiet = console.error;
console.error = () => {};
const run = async (input, id, params = {}) => {
  const r = await runRecipe(input, [{ id, params }], { sliceMs: Infinity });
  return r.ok ? P.valueToDisplayString(r.value) : 'ERR ' + r.error.message;
};
const IN = 'Hello World 12345 abcdef';

try {
  // ---- 0 is invalid: clear error naming the field --------------------------
  const invalid = [
    ['base_anything_encode', { baseRadix: 0 }, /Radix must be between 2 and 64/],
    ['kmac128', { macKey: 'k', outputBits: 0 }, /Output length must be at least 8 bits/],
    ['cshake256', { outputBits: 0 }, /Output length must be at least 8 bits/],
    ['tuplehash128', { outputBits: 0 }, /Output length/],
    ['parallelhash128', { blockSize: 0 }, /Block size must be at least 1/],
    ['parallelhash256', { outputBits: 0 }, /Output length/],
    ['aes_key_from_password', { password: 'pw', iterations: 0 }, /Iterations must be at least 1/],
    ['round_constant', { rconIndex: 0 }, /Rcon index must be at least 1/],
    ['lfsr_step', { lfsrWidth: 0 }, /LFSR width must be at least 1/],
    ['split_blocks', { splitBlockSize: 0 }, /Block size must be at least 1/],
    ['pad_pkcs7', { padBlockSize: 0 }, /Block size must be between 1 and 255/],
    ['pad_iso7816', { padBlockSize: 0 }, /Block size/],
    ['pad_zero', { padBlockSize: 0 }, /Block size/],
    ['pad_ansix923', { padBlockSize: 0 }, /Block size/],
    ['rotate_bits_left', { bitWidth: 0 }, /Bit width must be at least 1/],
    ['rotate_bits_right', { bitWidth: 0 }, /Bit width/],
    ['pack_bits', { bitsPerSymbol: 0 }, /Bits per symbol must be between 1 and 32/],
    ['unpack_bits', { bitsPerSymbol: 0 }, /Bits per symbol/],
    ['hkdf_derive', { length: 0 }, /Length must be at least 1/],
    ['pbkdf2_derive', { iterations: 0 }, /Iterations must be at least 1/],
    ['pbkdf2_derive', { keyLength: 0 }, /Key length must be at least 1/],
    ['number_to_base', { base: 0 }, /Base must be between 2 and 36/],
    ['base_to_number', { fromBase: 0 }, /Base must be between 2 and 36/],
    ['shake128', { outputLength: 0 }, /Output length must be at least 1/],
    ['shake256', { outputLength: 0 }, /Output length/],
    ['xorshift128', { seed: 5, count: 0 }, /Count must be at least 1/],
    ['fold_op', { width: 0 }, /Width must be at least 1/],
    ['unexpand_tabs', { tabWidth: 0 }, /Tab width must be at least 1/],
    ['seq_op', { seqStep: 0 }, /Step must not be 0/],
    ['pr_op', { prColumns: 0 }, /Columns must be at least 1/],
    ['split_op', { splitLines: 0 }, /Lines per chunk must be at least 1/],
    ['detect_transposition_period', { ntMaxPeriod: 0 }, /Max period must be at least 2/],
    ['reverse_shell', { port: 0 }, /Port must be at least 1/],
    ['xml_bomb', { depth: 0 }, /Depth must be at least 1/],
    ['blake2b', { outputLength: 0 }, /Output length must be at least 1/],
    ['blake2s', { outputLength: 0 }, /Output length/],
    ['blake3', { outputLength: 0 }, /Output length/],
    ['strings_extract', { stringsMinLen: 0 }, /Minimum length must be at least 1/],
    ['forensics_entropy_map', { entropyBlockSize: 0 }, /Block size must be at least 16/],
    ['derive_evp_key', { evpKeyBits: 0 }, /key size must be at least 8 bits/],
    ['derive_evp_key', { evpIterations: 0 }, /iterations must be at least 1/],
    ['acrostic_sweep', { stegpxMaxN: 0 }, /Max letter position must be at least 1/],
    ['zalgo', { intensity: 0 }, /Intensity must be at least 1/],
    ['mersenne_twister', { seed: 1, count: 0 }, /Count must be at least 1/],
    ['scrypt_derive', { salt: 'saltsalt', N: 0 }, /N \(cost\) must be at least 2/],
  ];
  for (const [id, params, re] of invalid) {
    // primitives read hex input (the pipeline refuses non-hex text before the parameters are checked)
    const HEXOPS = /^(round_constant|lfsr_step|split_blocks|pad_|rotate_bits_|pack_bits|unpack_bits)/;
    const out = await run(id === 'reverse_shell' ? '10.0.0.1' : HEXOPS.test(id) ? '00112233445566778899aabbccddeeff' : IN, id, params);
    // the schema bound ("must be at least N") answers first now; the op's own message is the fallback
    check(`${id} ${JSON.stringify(params)} -> clear error`, re.test(out) || /" must be at (least|most) /.test(out), out);
  }
  check('asn1_tree_view node limit 0 -> error', anyErr(/Node limit must be at least 1/, await run('3003020101', 'asn1_tree_view', { viewersAsn1MaxNodes: 0 })));
  check('vic_decode personal number 0 reaches the op', anyErr(/Personal number 0/, await run('1234567890123456789012345678901234567890', 'vic_decode', { vicPersonal: 0 })));

  // ---- 0 is meaningful: it reaches the op and changes the result -----------
  check('tail_lines n=0 -> no lines', (await run('a\nb\nc', 'tail_lines', { n: 0 })) === '');
  check('tail_lines absent n -> default 10', (await run('a\nb\nc', 'tail_lines', {})) === 'a\nb\nc');
  check('expand_tabs tabWidth=0 removes tabs', (await run('a\tb', 'expand_tabs', { tabWidth: 0 })) === 'ab');
  check('expand_tabs default 4', (await run('a\tb', 'expand_tabs', {})) === 'a    b');
  check('derive_evp_key iv bits 0 -> no IV line', !/iv =/.test(await run('pw', 'derive_evp_key', { evpIvBits: 0, evpSalt: '' })));
  // absent keeps the default
  check('blake2b absent length -> default 64 bytes', (await run('x', 'blake2b', {})).length === 128);
  check('pad_pkcs7 absent block size -> 16', (await run('00', 'pad_pkcs7', {})).length === 32);

  // ---- railfence / scytale -------------------------------------------------
  check('railfence_encode rails 0 -> error', anyErr(/Rails must be at least 1/, await run('HELLO', 'railfence_encode', { rails: 0 })));
  check('railfence_decode rails -2 -> error', anyErr(/Rails must be at least 1/, await run('HELLO', 'railfence_decode', { rails: -2 })));
  check('railfence rails 1 -> input', (await run('HELLO', 'railfence_encode', { rails: 1 })) === 'HELLO');
  check('railfence rails >= length -> input', (await run('HELLO', 'railfence_encode', { rails: 50 })) === 'HELLO');
  check('railfence_encode rails 1e9 -> schema bound error', /" must be at most /.test(await run('HELLO', 'railfence_encode', { rails: 1e9 })));
  check('railfence_decode rails > length -> input', (await run('HELLO', 'railfence_decode', { rails: 50 })) === 'HELLO');
  check('railfence_decode rails 1e9 -> schema bound error', /" must be at most /.test(await run('HELLO', 'railfence_decode', { rails: 1e9 })));
  check('railfence still WEARE/3', (await run('WEAREDISCOVEREDFLEEATONCE', 'railfence_encode', { rails: 3 })) === 'WECRLTEERDSOEEFEAOCAIVDEN');
  check('railfence_decode still WEARE/3', (await run('WECRLTEERDSOEEFEAOCAIVDEN', 'railfence_decode', { rails: 3 })) === 'WEAREDISCOVEREDFLEEATONCE');
  {
    const big = 'abcdefghij'.repeat(20000);
    const t = Date.now();
    const enc = await run(big, 'railfence_encode', { rails: 997 });
    const dec = await run(enc, 'railfence_decode', { rails: 997 });
    check('railfence 200k chars x 997 rails round trip is fast', dec === big && Date.now() - t < 5000, Date.now() - t);
  }
  check('scytale rows 0 -> error', anyErr(/Rows\/diameter must be at least 1/, await run('HELLO', 'scytale_encode', { rails: 0 })));
  check('scytale_decode rows -1 -> error', anyErr(/at least 1/, await run('HELLO', 'scytale_decode', { rails: -1 })));
  check('scytale rows > length -> input', (await run('HELLO', 'scytale_encode', { rails: 50 })) === 'HELLO');
  check('scytale_encode rails 1e9 -> schema bound error', /" must be at most /.test(await run('HELLO', 'scytale_encode', { rails: 1e9 })));

  // ---- output caps -----------------------------------------------------------
  check('repeat_string huge count refused', anyErr(/Output too large/, await run('abc', 'repeat_string', { count: 1e9 })));
  check('repeat_string 20000 repeats allowed (no silent 10000 clamp)', (await run('ab', 'repeat_string', { count: 20000 })).length === 40000);
  check('repeat_string count 0 -> empty', (await run('ab', 'repeat_string', { count: 0 })) === '');
  check('pad_string huge length refused', anyErr(/Output too large/, await run('abc', 'pad_string', { length: 1e9 })));
  check('zalgo huge intensity refused', anyErr(/Output too large/, await run('abc', 'zalgo', { intensity: 1e9 })));
  check('seq huge range refused', /Sequence too long/.test(await run('', 'seq_op', { seqLast: 1e9 })));
  check('generate_string huge length refused', anyErr(/Length too large/, await run('', 'generate_string', { length: 1e9 })));
  check('mersenne_twister huge count refused (no silent clamp)', anyErr(/Count must be at most 10000/, await run('', 'mersenne_twister', { seed: 1, count: 1e9 })));
  check('random_int huge count refused', anyErr(/Count must be at most 10000/, await run('', 'random_int', { count: 1e9 })));
  check('hmac_drbg huge count refused', anyErr(/Count must be at most 100/, await run('', 'hmac_drbg', { seed: 's', count: 1e9 })));
  check('shellcode_nop_sled huge length refused', anyErr(/Length must be between 1 and 100000/, await run('', 'shellcode_nop_sled', { length: 1e9 })));
  check('shellcode_pattern huge length refused', anyErr(/Length must be between 1 and 20280/, await run('', 'shellcode_pattern', { length: 1e9 })));
} finally {
  console.error = quiet;
  await server.close();
}
console.log(`\nopZeroAndCaps: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
