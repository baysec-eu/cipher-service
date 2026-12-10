/**
 * Parametric CRC engine + catalogue of common CRC models.
 *
 * Implements the Rocksoft / reveng parametric model with the six degrees of
 * freedom: width, poly, init, refIn, refOut, xorOut. One bit-at-a-time engine
 * backs every preset so the catalogue cannot drift from the engine. BigInt is
 * used throughout so 64-bit CRCs are exact.
 *
 * Every preset carries its published check value (the CRC over the ASCII string
 * "123456789", the standard CRC KAT); assertCatalogue() verifies all of them.
 */

const KAT = '123456789';

function toBytes(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  return new TextEncoder().encode(typeof input === 'string' ? input : String(input));
}

// Reflect the low `width` bits of a BigInt value.
function reflect(value, width) {
  const w = BigInt(width);
  let out = 0n;
  let v = value;
  for (let i = 0n; i < w; i++) {
    out = (out << 1n) | (v & 1n);
    v >>= 1n;
  }
  return out;
}

/**
 * Core parametric CRC. Returns the CRC as a BigInt (unmasked beyond width).
 * @param {Uint8Array} bytes
 * @param {{width:number, poly:bigint, init:bigint, refIn:boolean, refOut:boolean, xorOut:bigint}} model
 */
export function crcCompute(bytes, model) {
  const w = BigInt(model.width);
  if (w < 8n) throw new Error('CRC width must be >= 8');
  const mask = (1n << w) - 1n;
  const topbit = 1n << (w - 1n);
  const poly = BigInt(model.poly) & mask;
  let crc = BigInt(model.init) & mask;

  for (let n = 0; n < bytes.length; n++) {
    let byte = BigInt(bytes[n] & 0xff);
    if (model.refIn) byte = reflect(byte, 8);
    crc ^= (byte << (w - 8n)) & mask;
    for (let i = 0; i < 8; i++) {
      if (crc & topbit) {
        crc = ((crc << 1n) ^ poly) & mask;
      } else {
        crc = (crc << 1n) & mask;
      }
    }
  }

  if (model.refOut) crc = reflect(crc, model.width);
  crc = (crc ^ (BigInt(model.xorOut) & mask)) & mask;
  return crc;
}

function hexOf(value, width) {
  const digits = Math.ceil(width / 4);
  return value.toString(16).toUpperCase().padStart(digits, '0');
}

/**
 * CRC catalogue. Each entry: width, poly, init, refIn, refOut, xorOut, check.
 * Values are from the reveng CRC catalogue; `check` is the CRC of "123456789".
 */
export const CRC_CATALOGUE = {
  'CRC-8':              { width: 8,  poly: 0x07n,               init: 0x00n,               refIn: false, refOut: false, xorOut: 0x00n,               check: 0xF4n },
  'CRC-8/CDMA2000':     { width: 8,  poly: 0x9Bn,               init: 0xFFn,               refIn: false, refOut: false, xorOut: 0x00n,               check: 0xDAn },
  'CRC-16/CCITT-FALSE': { width: 16, poly: 0x1021n,             init: 0xFFFFn,             refIn: false, refOut: false, xorOut: 0x0000n,             check: 0x29B1n },
  'CRC-16/ARC':         { width: 16, poly: 0x8005n,             init: 0x0000n,             refIn: true,  refOut: true,  xorOut: 0x0000n,             check: 0xBB3Dn },
  'CRC-16/MODBUS':      { width: 16, poly: 0x8005n,             init: 0xFFFFn,             refIn: true,  refOut: true,  xorOut: 0x0000n,             check: 0x4B37n },
  'CRC-16/XMODEM':      { width: 16, poly: 0x1021n,             init: 0x0000n,             refIn: false, refOut: false, xorOut: 0x0000n,             check: 0x31C3n },
  'CRC-16/KERMIT':      { width: 16, poly: 0x1021n,             init: 0x0000n,             refIn: true,  refOut: true,  xorOut: 0x0000n,             check: 0x2189n },
  'CRC-16/USB':         { width: 16, poly: 0x8005n,             init: 0xFFFFn,             refIn: true,  refOut: true,  xorOut: 0xFFFFn,             check: 0xB4C8n },
  'CRC-32':             { width: 32, poly: 0x04C11DB7n,         init: 0xFFFFFFFFn,         refIn: true,  refOut: true,  xorOut: 0xFFFFFFFFn,         check: 0xCBF43926n },
  'CRC-32/BZIP2':       { width: 32, poly: 0x04C11DB7n,         init: 0xFFFFFFFFn,         refIn: false, refOut: false, xorOut: 0xFFFFFFFFn,         check: 0xFC891918n },
  'CRC-32C':            { width: 32, poly: 0x1EDC6F41n,         init: 0xFFFFFFFFn,         refIn: true,  refOut: true,  xorOut: 0xFFFFFFFFn,         check: 0xE3069283n },
  'CRC-32/MPEG-2':      { width: 32, poly: 0x04C11DB7n,         init: 0xFFFFFFFFn,         refIn: false, refOut: false, xorOut: 0x00000000n,         check: 0x0376E6E7n },
  'CRC-64/XZ':          { width: 64, poly: 0x42F0E1EBA9EA3693n, init: 0xFFFFFFFFFFFFFFFFn, refIn: true,  refOut: true,  xorOut: 0xFFFFFFFFFFFFFFFFn, check: 0x995DC9BBDF1939FAn },
  'CRC-64/ECMA-182':    { width: 64, poly: 0x42F0E1EBA9EA3693n, init: 0x0000000000000000n, refIn: false, refOut: false, xorOut: 0x0000000000000000n, check: 0x6C40DF5F0B497347n }
};

export const CRC_PRESET_NAMES = Object.keys(CRC_CATALOGUE);

function parseBig(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'bigint') return value;
  if (typeof value === 'number') return BigInt(Math.trunc(value));
  const s = String(value).trim();
  try {
    if (/^0x/i.test(s)) return BigInt(s);
    return BigInt(s);
  } catch {
    return fallback;
  }
}

function asBool(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value === 'boolean') return value;
  const s = String(value).toLowerCase();
  return s === 'true' || s === '1' || s === 'yes' || s === 'on';
}

/**
 * Operation entry point. Returns an uppercase hex digest string.
 * @param {string} input
 * @param {string} preset     catalogue name, or 'Custom'
 * @param {number|string} width
 * @param {string} poly       hex (e.g. "0x1021")
 * @param {string} init
 * @param {boolean|string} refIn
 * @param {boolean|string} refOut
 * @param {string} xorOut
 */
export function crc(input, preset = 'CRC-32', width, poly, init, refIn, refOut, xorOut) {
  const name = preset || 'CRC-32';
  let model;
  if (name !== 'Custom' && CRC_CATALOGUE[name]) {
    model = CRC_CATALOGUE[name];
  } else {
    const w = parseInt(width, 10);
    if (!Number.isFinite(w) || w < 8 || w > 64) {
      throw new Error('Custom CRC needs a width between 8 and 64');
    }
    model = {
      width: w,
      poly: parseBig(poly, 0x04C11DB7n),
      init: parseBig(init, 0n),
      refIn: asBool(refIn, false),
      refOut: asBool(refOut, false),
      xorOut: parseBig(xorOut, 0n)
    };
  }
  const value = crcCompute(toBytes(input), model);
  return hexOf(value, model.width);
}

/**
 * Verify every catalogue entry against its published check value.
 * Throws on the first mismatch; returns true when all pass.
 */
export function assertCatalogue() {
  const katBytes = toBytes(KAT);
  for (const [cname, model] of Object.entries(CRC_CATALOGUE)) {
    const got = crcCompute(katBytes, model);
    if (got !== model.check) {
      throw new Error(
        `CRC catalogue mismatch for ${cname}: expected ${hexOf(model.check, model.width)} got ${hexOf(got, model.width)}`
      );
    }
  }
  return true;
}
