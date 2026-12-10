// Correctness tests for the CRC catalogue, GOST family (Magma / Kuznyechik /
// Streebog), Generate All Hashes and the date / perms / oid / set / stats
// utilities. Loads the lib exactly as the UI does (applyOperation with named
// params) via Vite SSR, and also loads the primitive modules directly to assert
// published test vectors (standard CRC KAT, RFC 8891 / 7801 / 6986 vectors).
import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const crcMod = await server.ssrLoadModule('./src/lib/hashing/crcCatalogue.js');
const gostMod = await server.ssrLoadModule('./src/lib/hashing/gost.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
function check(name, got, expected) {
  const g = String(got), e = String(expected);
  if (g === e) pass++;
  else { fail++; fails.push(name); console.log(`FAIL ${name}\n   expected: ${e}\n   got:      ${g}`); }
}
function checkTrue(name, cond, detail = '') {
  if (cond) pass++; else { fail++; fails.push(name); console.log(`FAIL ${name} ${detail}`); }
}
const run = (id, input, params = {}) => applyOperation(id, input, params);

// ======================= CRC catalogue (check value over "123456789") =======================
// Self-verify every preset against its published check value.
checkTrue('CRC catalogue check values all pass', crcMod.assertCatalogue() === true);

const KAT = '123456789';
check('CRC-8',              await run('crc', KAT, { crcPreset: 'CRC-8' }), 'F4');
check('CRC-8/CDMA2000',     await run('crc', KAT, { crcPreset: 'CRC-8/CDMA2000' }), 'DA');
check('CRC-16/CCITT-FALSE', await run('crc', KAT, { crcPreset: 'CRC-16/CCITT-FALSE' }), '29B1');
check('CRC-16/ARC',         await run('crc', KAT, { crcPreset: 'CRC-16/ARC' }), 'BB3D');
check('CRC-16/MODBUS',      await run('crc', KAT, { crcPreset: 'CRC-16/MODBUS' }), '4B37');
check('CRC-16/XMODEM',      await run('crc', KAT, { crcPreset: 'CRC-16/XMODEM' }), '31C3');
check('CRC-16/KERMIT',      await run('crc', KAT, { crcPreset: 'CRC-16/KERMIT' }), '2189');
check('CRC-16/USB',         await run('crc', KAT, { crcPreset: 'CRC-16/USB' }), 'B4C8');
check('CRC-32',             await run('crc', KAT, { crcPreset: 'CRC-32' }), 'CBF43926');
check('CRC-32/BZIP2',       await run('crc', KAT, { crcPreset: 'CRC-32/BZIP2' }), 'FC891918');
check('CRC-32C',            await run('crc', KAT, { crcPreset: 'CRC-32C' }), 'E3069283');
check('CRC-32/MPEG-2',      await run('crc', KAT, { crcPreset: 'CRC-32/MPEG-2' }), '0376E6E7');
check('CRC-64/XZ',          await run('crc', KAT, { crcPreset: 'CRC-64/XZ' }), '995DC9BBDF1939FA');
check('CRC-64/ECMA-182',    await run('crc', KAT, { crcPreset: 'CRC-64/ECMA-182' }), '6C40DF5F0B497347');
// Default (no params) = CRC-32.
check('CRC default = CRC-32', await run('crc', KAT), 'CBF43926');
// Custom parameters reproduce CRC-32.
check('CRC custom = CRC-32', await run('crc', KAT, {
  crcPreset: 'Custom', crcWidth: 32, crcPoly: '0x04C11DB7', crcInit: '0xFFFFFFFF',
  crcRefIn: true, crcRefOut: true, crcXorOut: '0xFFFFFFFF'
}), 'CBF43926');

// ======================= Generate All Hashes =======================
const allHashes = await run('generate_all_hashes', 'abc');
checkTrue('generate_all_hashes has MD5 row', /MD5\s+900150983cd24fb0d6963f7d28e17f72/.test(allHashes));
checkTrue('generate_all_hashes has SHA256 row', /SHA256\s+ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad/.test(allHashes));
checkTrue('generate_all_hashes has Streebog-256 row', /Streebog-256/.test(allHashes));
checkTrue('generate_all_hashes is a string table', typeof allHashes === 'string' && allHashes.split('\n').length >= 12);

// ======================= GOST Magma (RFC 8891) =======================
const MAGMA_KEY = 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff';
check('Magma encrypt (RFC 8891)', await run('gost_magma_encrypt', 'fedcba9876543210', { key: MAGMA_KEY }), '4ee901e5c2d8ca3d');
check('Magma decrypt (RFC 8891)', await run('gost_magma_decrypt', '4ee901e5c2d8ca3d', { key: MAGMA_KEY }), 'fedcba9876543210');
// Round trip, multi-block, non-trivial.
const magmaCt = await run('gost_magma_encrypt', '00112233445566778899aabbccddeeff', { key: MAGMA_KEY });
check('Magma round-trip (2 blocks)', await run('gost_magma_decrypt', magmaCt, { key: MAGMA_KEY }), '00112233445566778899aabbccddeeff');

// ======================= GOST Kuznyechik (RFC 7801) =======================
const KUZ_KEY = '8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef';
check('Kuznyechik encrypt (RFC 7801)', await run('kuznyechik_encrypt', '1122334455667700ffeeddccbbaa9988', { key: KUZ_KEY }), '7f679d90bebc24305a468d42b9d4edcd');
check('Kuznyechik decrypt (RFC 7801)', await run('kuznyechik_decrypt', '7f679d90bebc24305a468d42b9d4edcd', { key: KUZ_KEY }), '1122334455667700ffeeddccbbaa9988');

// ======================= Streebog (RFC 6986 + de-facto tool vectors) =======================
// RFC 6986 informative examples (core, big-endian message presentation).
checkTrue('Streebog RFC 6986 + tool vectors all pass', gostMod.assertStreebogVectors() === true);
// De-facto tool vectors through the registered op (openssl gost-engine / pygost byte order).
check('Streebog-256 fox', await run('streebog256', 'The quick brown fox jumps over the lazy dog'),
  '3e7dea7f2384b6c5a3d0e24aaa29c05e89ddd762145030ec22c71a6db8b2c1f4');
check('Streebog-512 fox', await run('streebog512', 'The quick brown fox jumps over the lazy dog'),
  'd2b793a0bb6cb5904828b5b6dcfb443bb8f33efc06ad09368878ae4cdc8245b97e60802469bed1e7c21a64ff0b179a6a1e0bb74d92965450a0adab69162c00fe');
check('Streebog-256 empty', await run('streebog256', ''), '3f539a213e97c802cc229d474c6aa32a825a360b2a933a949fd925208d9ce1bb');

// ======================= Date translate / delta / diff =======================
check('date_translate ISO round-trip', await run('date_translate', '2021-06-15T12:30:45.000Z', { dateTargetFormat: 'ISO', dateTimezone: 'UTC' }), '2021-06-15T12:30:45.000Z');
check('date_translate to unix', await run('date_translate', '2021-06-15T12:30:45.000Z', { dateTargetFormat: 'unix' }), '1623760245');
check('date_translate unix -> pattern', await run('date_translate', '1623760245', { dateTargetFormat: 'YYYY-MM-DD HH:mm:ss', dateTimezone: 'UTC' }), '2021-06-15 12:30:45');
check('date_translate offset', await run('date_translate', '2021-06-15T12:30:45.000Z', { dateTargetFormat: 'YYYY-MM-DD HH:mm:ss ZZ', dateTimezone: '+02:00' }), '2021-06-15 14:30:45 +02:00');
check('date_translate default format (no params) = ISO', await run('date_translate', '1623760245'), '2021-06-15T12:30:45.000Z');
check('date_delta +1d', await run('date_delta', '2021-06-15T12:00:00.000Z', { dateDelta: '+1d' }), '2021-06-16T12:00:00.000Z');
// Each term carries its own sign; an unsigned term is positive. "-2h 30m" = -2h +30m.
check('date_delta -2h +30m', await run('date_delta', '2021-06-15T12:00:00.000Z', { dateDelta: '-2h 30m' }), '2021-06-15T10:30:00.000Z');
check('date_delta -2h -30m', await run('date_delta', '2021-06-15T12:00:00.000Z', { dateDelta: '-2h -30m' }), '2021-06-15T09:30:00.000Z');
check('date_delta 1 month clamp', await run('date_delta', '2021-01-31T00:00:00.000Z', { dateDelta: '1mo' }), '2021-02-28T00:00:00.000Z');
checkTrue('date_diff reports breakdown', /breakdown:\s+1 days, 2 hours, 30 minutes/.test(await run('date_diff', '2021-06-15T12:00:00Z', { dateOther: '2021-06-16T14:30:00Z' })));

// ======================= UNIX permissions (both ways) =======================
checkTrue('perms 0755 -> rwxr-xr-x', /symbolic:\s+rwxr-xr-x/.test(await run('parse_unix_permissions', '0755', {})));
checkTrue('perms rwxr-xr-x -> 0755', /octal:\s+0755/.test(await run('parse_unix_permissions', 'rwxr-xr-x', {})));
checkTrue('perms setuid 4755 -> rwsr-xr-x', /symbolic:\s+rwsr-xr-x/.test(await run('parse_unix_permissions', '4755', {})));
checkTrue('perms rwsr-xr-x -> 4755', /octal:\s+4755/.test(await run('parse_unix_permissions', 'rwsr-xr-x', {})));
// Round trip octal -> symbolic -> octal for several modes.
for (const oct of ['0644', '0755', '0777', '0700', '1777', '4755', '2755']) {
  const sym = (await run('parse_unix_permissions', oct, { permMode: 'octal' })).match(/symbolic:\s+(\S+)/)[1];
  const back = (await run('parse_unix_permissions', sym, { permMode: 'symbolic' })).match(/octal:\s+(\S+)/)[1];
  check(`perms round-trip ${oct}`, back, oct);
}

// ======================= OID encode / decode (both ways) =======================
check('oid_encode rsaEncryption', await run('oid_encode', '1.2.840.113549.1.1.1'), '06092A864886F70D010101');
check('oid_decode rsaEncryption', await run('oid_decode', '06092A864886F70D010101'), '1.2.840.113549.1.1.1');
check('oid_decode without tag', await run('oid_decode', '2A864886F70D010101'), '1.2.840.113549.1.1.1');
for (const oid of ['1.2.840.10045.2.1', '2.5.4.3', '1.3.6.1.4.1.311.21.20', '2.16.840.1.101.3.4.2.1']) {
  check(`oid round-trip ${oid}`, await run('oid_decode', await run('oid_encode', oid)), oid);
}
checkTrue('parse_oid names ecPublicKey', /ecPublicKey/.test(await run('parse_oid', '1.2.840.10045.2.1')));

// ======================= Set operations =======================
check('set union', await run('set_ops', 'a\nb\nc', { setOperation: 'union', setB: 'b\nc\nd' }), 'a\nb\nc\nd');
check('set intersection', await run('set_ops', 'a\nb\nc', { setOperation: 'intersection', setB: 'b\nc\nd' }), 'b\nc');
check('set difference', await run('set_ops', 'a\nb\nc', { setOperation: 'difference', setB: 'b\nc\nd' }), 'a');
check('set symmetric difference', await run('set_ops', 'a\nb\nc', { setOperation: 'symmetric_difference', setB: 'b\nc\nd' }), 'a\nd');
check('set union default (no params)', await run('set_ops', 'x\ny', {}), 'x\ny');

// ======================= Data statistics =======================
const stats = await run('statistics', '1 2 3 4 5', { statMode: 'numeric' });
checkTrue('statistics count', /count:\s+5/.test(stats));
checkTrue('statistics sum', /sum:\s+15/.test(stats));
checkTrue('statistics mean', /mean:\s+3/.test(stats));
checkTrue('statistics median', /median:\s+3/.test(stats));
checkTrue('statistics min/max', /min:\s+1/.test(stats) && /max:\s+5/.test(stats));
const statsLines = await run('statistics', 'apple\nbanana\napple\ncherry', { statMode: 'lines' });
checkTrue('statistics lines count', /lines:\s+4/.test(statsLines));
checkTrue('statistics unique lines', /unique lines:\s+3/.test(statsLines));

console.log(`\nCRC/GOST/misc suite: ${pass} passed, ${fail} failed`);
if (fail) console.log('Failed:', fails.join(', '));
await server.close();
process.exit(fail ? 1 : 0);
