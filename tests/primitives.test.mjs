// Correctness tests for the crypto/binary PRIMITIVE construction kit.
// Headline proof: the kit rebuilds AES-128 and matches the FIPS-197 known-answer
// test. Also asserts GF(2^8) vectors, S-box spot values + full inverse, the
// MixColumns column vector, the FIPS-197 Appendix A.1 key schedule, that the
// primitive CHAIN (via chainOperations) equals the monolithic block encrypt,
// and that every reversible binary/generic primitive round-trips. Ops run
// through applyOperation exactly as the UI would (named params and defaults).
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import { readFileSync } from 'fs';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation, chainOperations } = mod;

let nobleAes = null;
try { nobleAes = await server.ssrLoadModule('@noble/ciphers/aes.js'); } catch { /* optional */ }

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, detail = '') {
  if (cond) { passed++; }
  else { failed++; failures.push(`${name}${detail ? ': ' + detail : ''}`); console.log(`FAIL  ${name}${detail ? ' - ' + detail : ''}`); }
}
async function eq(name, opId, input, params, want) {
  try {
    const got = await applyOperation(opId, input, params);
    check(name, got === want, `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`);
    return got;
  } catch (e) {
    check(name, false, `threw ${e.message}`);
    return undefined;
  }
}
async function roundtrip(name, encId, decId, input, encParams = {}, decParams = {}) {
  try {
    const enc = await applyOperation(encId, input, encParams);
    const dec = await applyOperation(decId, enc, decParams);
    check(name, dec === input.toLowerCase(), `rt: ${input} -> ${enc} -> ${dec}`);
  } catch (e) {
    check(name, false, `threw ${e.message}`);
  }
}
const fromHex = (h) => new Uint8Array(h.match(/.{2}/g).map(b => parseInt(b, 16)));
const toHex = (u8) => Array.from(u8).map(b => b.toString(16).padStart(2, '0')).join('');

// ---- GF(2^8) vectors ----------------------------------------------------
await eq('gf_mul 0x57*0x13=0xfe', 'gf_mul', '57', { operandB: '13', polynomial: '0x11b' }, 'fe');
await eq('gf_mul 0x57*0x83=0xc1', 'gf_mul', '57', { operandB: '83', polynomial: '0x11b' }, 'c1');
await eq('gf_mul default poly', 'gf_mul', '57', { operandB: '13' }, 'fe'); // polynomial omitted -> 0x11b
await eq('gf_add == xor', 'gf_add', 'aa', { operandB: 'ff' }, '55');
await eq('gf_pow 3^2 in field', 'gf_pow', '03', { gfExponent: 2 }, '05'); // 3*3 = 5 in AES field
// gf_inverse: a * inv(a) == 1 for all non-zero; inv(0)=0
{
  let ok = true;
  for (let i = 1; i < 256; i++) {
    const h = i.toString(16).padStart(2, '0');
    const inv = await applyOperation('gf_inverse', h, {});
    const prod = await applyOperation('gf_mul', h, { operandB: inv });
    if (prod !== '01') { ok = false; break; }
  }
  check('gf_inverse: a*inv(a)=1 for all nonzero', ok);
  check('gf_inverse(0)=0', (await applyOperation('gf_inverse', '00', {})) === '00');
}

// ---- AES S-box spot values + full inverse round-trip --------------------
await eq('aes_sbox[00]=63', 'aes_sbox', '00', {}, '63');
await eq('aes_sbox[53]=ed', 'aes_sbox', '53', {}, 'ed');
{
  // every byte: inv_sbox(sbox(x)) == x
  const all = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0')).join('');
  const sb = await applyOperation('aes_sbox', all, {});
  const back = await applyOperation('aes_inv_sbox', sb, {});
  check('aes S-box full inverse round-trip', back === all);
}

// ---- MixColumns column vector (FIPS-197) --------------------------------
{
  const state = 'd4bf5d30'.repeat(4); // columns independent -> first column is the FIPS example
  const mc = await applyOperation('aes_mixcolumns', state, {});
  check('aes_mixcolumns d4bf5d30 -> 046681e5', mc.slice(0, 8) === '046681e5', mc);
  const inv = await applyOperation('aes_inv_mixcolumns', mc, {});
  check('aes_inv_mixcolumns round-trip', inv === state);
}
await roundtrip('aes_shiftrows round-trip', 'aes_shiftrows', 'aes_inv_shiftrows', '000102030405060708090a0b0c0d0e0f');
await roundtrip('aes_subbytes round-trip', 'aes_subbytes', 'aes_inv_subbytes', '000102030405060708090a0b0c0d0e0f');

// ---- Key expansion vs FIPS-197 Appendix A.1 -----------------------------
{
  const exp = await applyOperation('aes_key_expansion', '2b7e151628aed2a6abf7158809cf4f3c', {});
  check('keyexp len 176 bytes', exp.length === 352, `len ${exp.length}`);
  check('keyexp w0..w3 == key', exp.slice(0, 32) === '2b7e151628aed2a6abf7158809cf4f3c');
  check('keyexp w4 = a0fafe17', exp.slice(32, 40) === 'a0fafe17', exp.slice(32, 40));
  check('keyexp w5 = 88542cb1', exp.slice(40, 48) === '88542cb1', exp.slice(40, 48));
  check('keyexp w43 (last) = b6630ca6', exp.slice(-8) === 'b6630ca6', exp.slice(-8));
  // round-key 0 is always the key itself
  const rk0 = await applyOperation('aes_round_key', exp, { roundIndex: 0 });
  check('aes_round_key(0) == key', rk0 === '2b7e151628aed2a6abf7158809cf4f3c');
  const rk10 = await applyOperation('aes_round_key', exp, { roundIndex: 10 });
  check('aes_round_key(10) == last 16 bytes', rk10 === exp.slice(-32));
}

// ---- FULL AES-128 block KAT (the headline proof) ------------------------
const PT = '00112233445566778899aabbccddeeff';
const K128 = '000102030405060708090a0b0c0d0e0f';
const CT128 = '69c4e0d86a7b0430d8cdb78070b4c55a';
await eq('AES-128 encrypt == FIPS-197 C.1', 'aes_block_encrypt_from_primitives', PT, { aesKey: K128 }, CT128);
await eq('AES-128 decrypt inverts', 'aes_block_decrypt_from_primitives', CT128, { aesKey: K128 }, PT);
// AES-192 / AES-256 KAT (FIPS-197 C.2 / C.3)
await eq('AES-192 encrypt == FIPS-197 C.2', 'aes_block_encrypt_from_primitives', PT,
  { aesKey: '000102030405060708090a0b0c0d0e0f1011121314151617' }, 'dda97ca4864cdfe06eaf70a0ec0d7191');
await eq('AES-256 encrypt == FIPS-197 C.3', 'aes_block_encrypt_from_primitives', PT,
  { aesKey: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f' }, '8ea2b7ca516745bfeafc49904b496089');

// Independent cross-check against @noble/ciphers ECB (single block, no padding)
if (nobleAes && nobleAes.ecb) {
  try {
    const ct = nobleAes.ecb(fromHex(K128), { disablePadding: true }).encrypt(fromHex(PT));
    check('AES-128 matches @noble ECB', toHex(ct) === CT128, toHex(ct));
  } catch (e) {
    check('AES-128 matches @noble ECB', false, e.message);
  }
}

// ---- The primitive CHAIN equals the monolithic encrypt ------------------
{
  const exp = await applyOperation('aes_key_expansion', K128, {});
  const rk = async (n) => applyOperation('aes_round_key', exp, { roundIndex: n });
  const chain = [{ id: 'aes_addroundkey', params: { roundKey: await rk(0) } }];
  for (let r = 1; r <= 9; r++) {
    chain.push({ id: 'aes_subbytes', params: {} });
    chain.push({ id: 'aes_shiftrows', params: {} });
    chain.push({ id: 'aes_mixcolumns', params: {} });
    chain.push({ id: 'aes_addroundkey', params: { roundKey: await rk(r) } });
  }
  chain.push({ id: 'aes_subbytes', params: {} });
  chain.push({ id: 'aes_shiftrows', params: {} });
  chain.push({ id: 'aes_addroundkey', params: { roundKey: await rk(10) } });
  const chained = await chainOperations(PT, chain);
  check('primitive chain == monolithic AES-128', chained === CT128, chained);
  check('primitive chain == FIPS ciphertext', chained === CT128);
}

// ---- The bundled example recipe reproduces the FIPS ciphertext ----------
{
  const recipe = JSON.parse(readFileSync('./src/lib/primitives/aesFromPrimitives.recipe.json', 'utf8'));
  const chain = recipe.operations.map((o) => ({ id: o.operation, params: o.parameters || {} }));
  const out = await chainOperations(recipe.metadata.input, chain);
  check('example recipe reproduces FIPS ciphertext', out === recipe.metadata.expectedOutput, out);
  check('example recipe has 40 steps', recipe.operations.length === 40);
}

// ---- Generic composable primitives --------------------------------------
{
  // custom S-box = identity-shifted table; round-trip via inverse
  const sbox = Array.from({ length: 256 }, (_, i) => ((i + 1) & 0xff).toString(16).padStart(2, '0')).join('');
  const inp = '00112233ff';
  const sub = await applyOperation('sub_bytes', inp, { sboxTable: sbox });
  check('sub_bytes applies table', sub === '01122334' + '00');
  const unsub = await applyOperation('inv_sub_bytes', sub, { sboxTable: sbox });
  check('inv_sub_bytes round-trip', unsub === inp);
}
await eq('permute_bytes value', 'permute_bytes', '00112233', { permTable: '3 2 1 0' }, '33221100');
await roundtrip('permute_bytes inverse', 'permute_bytes', 'permute_bytes_inverse', '00112233', { permTable: '3 2 1 0' }, { permTable: '3 2 1 0' });
await roundtrip('permute_bits inverse', 'permute_bits', 'permute_bits_inverse', 'a5', { permTable: '7 6 5 4 3 2 1 0' }, { permTable: '7 6 5 4 3 2 1 0' });
await eq('p_box duplicates bits', 'p_box', '80', { permTable: '0 0 1 1' }, 'c0');
await roundtrip('xor_blocks self-inverse', 'xor_blocks', 'xor_blocks', '00112233', { operandB: 'a1b2' }, { operandB: 'a1b2' });
for (const f of ['xor', 'addmod', 'sbox']) {
  await roundtrip(`feistel_round(${f}) inverse`, 'feistel_round', 'feistel_round_inverse', '0011223344556677', { roundKey: 'aabbcc', feistelFunc: f }, { roundKey: 'aabbcc', feistelFunc: f });
}
await eq('split_blocks value', 'split_blocks', '00112233445566778899', { splitBlockSize: 4 }, '00112233 44556677 8899');
await eq('join_blocks value', 'join_blocks', '00112233 44556677 8899', {}, '00112233445566778899');
// padding schemes (round-trip + block alignment)
for (const [pad, unpad, up] of [
  ['pad_pkcs7', 'unpad_pkcs7', { padBlockSize: 16 }],
  ['pad_iso7816', 'unpad_iso7816', {}],
  ['pad_ansix923', 'unpad_ansix923', { padBlockSize: 16 }],
  ['pad_zero', 'unpad_zero', {}],
]) {
  const padded = await applyOperation(pad, '00112233', { padBlockSize: 16 });
  check(`${pad} aligns to block`, (padded.length / 2) % 16 === 0, padded);
  const back = await applyOperation(unpad, padded, up);
  check(`${pad}/${unpad} round-trip`, back === '00112233', back);
}
// pkcs7 default blockSize (omitted) must still work (default 16)
{
  const padded = await applyOperation('pad_pkcs7', '00112233445566778899aabbccddeeff', {});
  check('pad_pkcs7 default adds full block', (padded.length / 2) === 32, padded);
}

// ---- GENERIC blocks: AES is only a preset ------------------------------
// sbox_generate with AES params reproduces the AES S-box byte-for-byte, and
// aes_sbox output is unchanged.
{
  const gen = await applyOperation('sbox_generate', '', { polynomial: '0x11b', affineMatrix: '0x1f', affineConst: '0x63' });
  const aesTable = await applyOperation('aes_sbox', '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff', {});
  check('sbox_generate(AES params) == AES S-box table', gen === aesTable, gen.slice(0, 8));
}
// aes_sbox still correct after becoming a preset-backed path
await eq('aes_sbox[00]=63 (preset)', 'aes_sbox', '00', {}, '63');
await eq('aes_sbox[53]=ed (preset)', 'aes_sbox', '53', {}, 'ed');

// generic shift_rows / mix_columns inverses round-trip (non-AES params)
await roundtrip('shift_rows inverse (non-AES offsets)', 'shift_rows', 'shift_rows_inverse',
  '00112233445566778899aabbccddeeff', { stateRows: 4, stateCols: 4, offsets: '0,2,1,3', direction: 'left' }, { stateRows: 4, stateCols: 4, offsets: '0,2,1,3', direction: 'left' });
await roundtrip('mix_columns inverse (non-AES matrix)', 'mix_columns', 'mix_columns_inverse',
  '00112233445566778899aabbccddeeff', { matrix: '03,01,02,01', polynomial: '0x11b', stateRows: 4, stateCols: 4 }, { matrix: '03,01,02,01', polynomial: '0x11b', stateRows: 4, stateCols: 4 });
await roundtrip('linear_layer inverse', 'linear_layer', 'linear_layer_inverse', 'a5',
  { bitMatrix: '01000000;00100000;00010000;00001000;00000100;00000010;00000001;10000000' }, { bitMatrix: '01000000;00100000;00010000;00001000;00000100;00000010;00000001;10000000' });
await roundtrip('swap_halves self-inverse', 'swap_halves', 'swap_halves', '0011223344556677');
await roundtrip('rotate_bytes inverse', 'rotate_bytes_left', 'rotate_bytes_right', '0011223344', { rotateAmount: 2 }, { rotateAmount: 2 });
await eq('round_constant[1]=01', 'round_constant', '', { rconIndex: 1, polynomial: '0x11b' }, '01');
await eq('round_constant[9]=1b', 'round_constant', '', { rconIndex: 9, polynomial: '0x11b' }, '1b');
await eq('round_constant[10]=36', 'round_constant', '', { rconIndex: 10, polynomial: '0x11b' }, '36');
await eq('rotate_bytes_left RotWord', 'rotate_bytes_left', '09cf4f3c', { rotateAmount: 1 }, 'cf4f3c09');

// DEMO 1: AES-128 KAT via a chain of GENERIC ops configured with AES params
{
  const aesSbox = await applyOperation('sbox_generate', '', { polynomial: '0x11b', affineMatrix: '0x1f', affineConst: '0x63' });
  const exp = await applyOperation('aes_key_expansion', K128, {});
  const rk = async (n) => applyOperation('aes_round_key', exp, { roundIndex: n });
  const mk = (id, params = {}) => ({ id, params });
  const chain = [mk('xor_blocks', { operandB: await rk(0) })];
  for (let r = 1; r <= 9; r++) {
    chain.push(mk('sub_bytes', { sboxTable: aesSbox }));
    chain.push(mk('shift_rows', { stateRows: 4, stateCols: 4, offsets: '0,1,2,3', direction: 'left' }));
    chain.push(mk('mix_columns', { matrix: '02,03,01,01', polynomial: '0x11b', stateRows: 4, stateCols: 4 }));
    chain.push(mk('xor_blocks', { operandB: await rk(r) }));
  }
  chain.push(mk('sub_bytes', { sboxTable: aesSbox }));
  chain.push(mk('shift_rows', { stateRows: 4, stateCols: 4, offsets: '0,1,2,3', direction: 'left' }));
  chain.push(mk('xor_blocks', { operandB: await rk(10) }));
  const out = await chainOperations(PT, chain);
  check('GENERIC-op chain (AES params) == FIPS ciphertext', out === CT128, out);
}

// DEMO 2: a "build your own cipher" toy SPN from ONLY generic ops with NON-AES
// params (different S-box field+const, non-AES offsets, different invertible
// matrix, key XOR) that encrypts and decrypts with an exact round-trip.
{
  const toySbox = await applyOperation('sbox_generate', '', { polynomial: '0x11d', affineMatrix: '0x1f', affineConst: '0x00' });
  const K0 = 'cafebabedeadbeef0011223344556677';
  const K1 = '0123456789abcdeffedcba9876543210';
  const MATRIX = '03,01,02,01';
  const PTtoy = '00112233445566778899aabbccddeeff';
  // encrypt: AddKey -> SubBytes -> ShiftRows -> MixColumns -> AddKey
  const ct = await chainOperations(PTtoy, [
    { id: 'xor_blocks', params: { operandB: K0 } },
    { id: 'sub_bytes', params: { sboxTable: toySbox } },
    { id: 'shift_rows', params: { stateRows: 4, stateCols: 4, offsets: '0,2,1,3', direction: 'left' } },
    { id: 'mix_columns', params: { matrix: MATRIX, polynomial: '0x11b', stateRows: 4, stateCols: 4 } },
    { id: 'xor_blocks', params: { operandB: K1 } },
  ]);
  check('toy SPN produces non-trivial ciphertext', ct !== PTtoy && ct.length === 32, ct);
  // decrypt: reverse order with inverse ops
  const pt = await chainOperations(ct, [
    { id: 'xor_blocks', params: { operandB: K1 } },
    { id: 'mix_columns_inverse', params: { matrix: MATRIX, polynomial: '0x11b', stateRows: 4, stateCols: 4 } },
    { id: 'shift_rows_inverse', params: { stateRows: 4, stateCols: 4, offsets: '0,2,1,3', direction: 'left' } },
    { id: 'inv_sub_bytes', params: { sboxTable: toySbox } },
    { id: 'xor_blocks', params: { operandB: K0 } },
  ]);
  check('toy SPN (non-AES) encrypt->decrypt round-trips', pt === PTtoy, pt);
}

// DEMO 3: a toy 2-round Feistel built from generic ops, round-trips via inverse
{
  const PTf = '0011223344556677';
  const K = ['aabbccdd', '11223344'];
  // encrypt: two feistel rounds (left/right swap each round is implicit in feistel_round)
  let st = PTf;
  st = await applyOperation('feistel_round', st, { roundKey: K[0], feistelFunc: 'sbox' });
  st = await applyOperation('feistel_round', st, { roundKey: K[1], feistelFunc: 'sbox' });
  // decrypt: inverse rounds in reverse order
  let dt = st;
  dt = await applyOperation('feistel_round_inverse', dt, { roundKey: K[1], feistelFunc: 'sbox' });
  dt = await applyOperation('feistel_round_inverse', dt, { roundKey: K[0], feistelFunc: 'sbox' });
  check('toy 2-round Feistel round-trips', dt === PTf, dt);
}

// DEMO 4: a single ChaCha20 quarter-round from add_mod / rotate_bits / xor,
// checked against the RFC 8439 quarter-round test vector.
{
  let a = '11111111', b = '01020304', c = '9b8d6f43', d = '01234567';
  const add = (x, y) => applyOperation('add_mod', x, { operandB: y, wordSize: 32, endian: 'big' });
  const xor = (x, y) => applyOperation('xor_blocks', x, { operandB: y });
  const rol = (x, n) => applyOperation('rotate_bits_left', x, { rotateAmount: n, bitWidth: 32 });
  a = await add(a, b); d = await xor(d, a); d = await rol(d, 16);
  c = await add(c, d); b = await xor(b, c); b = await rol(b, 12);
  a = await add(a, b); d = await xor(d, a); d = await rol(d, 8);
  c = await add(c, d); b = await xor(b, c); b = await rol(b, 7);
  check('ARX ChaCha QR a == RFC 8439', a === 'ea2a92f4', a);
  check('ARX ChaCha QR b == RFC 8439', b === 'cb1cf8ce', b);
  check('ARX ChaCha QR c == RFC 8439', c === '4581472e', c);
  check('ARX ChaCha QR d == RFC 8439', d === '5881c4bb', d);
}

// ---- Binary / bit-level primitives (round-trips + vectors) --------------
const BIN = '0123456789abcdeff0';
for (const [name, op] of [['bit_reverse', 'bit_reverse'], ['nibble_swap', 'nibble_swap'], ['byte_reverse', 'byte_reverse']]) {
  const once = await applyOperation(op, BIN, {});
  const twice = await applyOperation(op, once, {});
  check(`${name} self-inverse`, twice === BIN, `${once} -> ${twice}`);
}
await eq('nibble_swap value', 'nibble_swap', 'ab', {}, 'ba');
await eq('byte_reverse value', 'byte_reverse', '00112233', {}, '33221100');
await eq('bit_reverse value', 'bit_reverse', '80', {}, '01');
await roundtrip('rotate_bits w8 roundtrip', 'rotate_bits_left', 'rotate_bits_right', BIN, { rotateAmount: 3, bitWidth: 8 }, { rotateAmount: 3, bitWidth: 8 });
await roundtrip('rotate_bits w32 roundtrip', 'rotate_bits_left', 'rotate_bits_right', '12345678', { rotateAmount: 5, bitWidth: 32 }, { rotateAmount: 5, bitWidth: 32 });
await eq('rotate_bits_left 0x80 by1 w8', 'rotate_bits_left', '80', { rotateAmount: 1, bitWidth: 8 }, '01');
await eq('rotate_bits default width (8)', 'rotate_bits_left', '80', { rotateAmount: 1 }, '01');
await roundtrip('gray enc/dec roundtrip', 'gray_encode', 'gray_decode', BIN);
await eq('gray_encode value', 'gray_encode', '00ff', {}, '0080');
await eq('bytes_to_bits value', 'bytes_to_bits', 'ab', {}, '10101011');
await roundtrip('bytes<->bits roundtrip', 'bytes_to_bits', 'bits_to_bytes', BIN);
await eq('unpack_bits nibbles', 'unpack_bits', 'a5', { bitsPerSymbol: 4 }, '10 5');
await roundtrip('pack/unpack 4-bit roundtrip', 'unpack_bits', 'pack_bits', BIN, { bitsPerSymbol: 4 }, { bitsPerSymbol: 4 });
await roundtrip('pack/unpack 2-bit roundtrip', 'unpack_bits', 'pack_bits', BIN, { bitsPerSymbol: 2 }, { bitsPerSymbol: 2 });
await roundtrip('interleave roundtrip', 'interleave', 'deinterleave', '0011223344556677', { interleaveColumns: 4 }, { interleaveColumns: 4 });
await eq('popcount ff00', 'popcount', 'ff00', {}, '8');
await eq('parity ff (even)', 'parity', 'ff', {}, '0');
await eq('parity 7f (odd)', 'parity', '7f', {}, '1');
await eq('bitwise_concat', 'bitwise_concat', 'aa', { operandB: 'bbcc' }, 'aabbcc');

// ---- edge cases ---------------------------------------------------------
await eq('aes_sbox empty input', 'aes_sbox', '', {}, '');
await eq('gf_mul empty input', 'gf_mul', '', { operandB: '13' }, '');
await eq('popcount empty', 'popcount', '', {}, '0');
// state-size guards
await (async () => {
  try { await applyOperation('aes_subbytes', '0011', {}); check('aes_subbytes rejects wrong size', false, 'no throw'); }
  catch (e) { check('aes_subbytes rejects wrong size', /16 bytes/.test(e.message), e.message); }
})();
await (async () => {
  try { await applyOperation('aes_block_encrypt_from_primitives', PT, { aesKey: '00' }); check('encrypt rejects bad key', false, 'no throw'); }
  catch (e) { check('encrypt rejects bad key', /16, 24 or 32/.test(e.message), e.message); }
})();

console.log(`\nprimitives.test: ${passed} passed, ${failed} failed`);
if (failures.length) { console.log('Failures:\n' + failures.map(f => '  - ' + f).join('\n')); }
await server.close();
process.exit(failed ? 1 : 0);
