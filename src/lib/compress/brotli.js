// Brotli decoder (RFC 7932). Pure JS, keeps the whole output in memory, so
// back-references never need a separate ring buffer. Errors carry the input
// byte offset (and bit) where the problem was detected.

import { OutBuf, CompressError, DEFAULT_LIMIT } from './common.js';
import { getDictionary, NDBITS, TRANSFORMS, LUT0, LUT1, LUT2 } from './brotliDict.js';

const INS_BASE = [0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26, 34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594];
const INS_EXTRA = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24];
const CPY_BASE = [2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18, 22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118];
const CPY_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24];
const BC_BASE = [1, 5, 9, 13, 17, 25, 33, 41, 49, 65, 81, 97, 113, 145, 177, 209, 241, 305, 369, 497, 753, 1265, 2289, 4337, 8433, 16625];
const BC_EXTRA = [2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24];
// insert-and-copy cell (code >> 6) -> [insert code offset, copy code offset]
const CELL_INS = [0, 0, 0, 0, 8, 8, 0, 16, 8, 16, 16];
const CELL_CPY = [0, 8, 0, 8, 0, 8, 16, 0, 16, 8, 16];
const CL_ORDER = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];

const DOFFSET = (() => {
  const o = new Int32Array(25);
  for (let l = 0; l < 24; l++) o[l + 1] = o[l] + (l >= 4 ? l << NDBITS[l] : 0);
  return o;
})();

// Two-level canonical Huffman table. Entry = (bits << 20) | value. A root entry
// with bits >= 16 points to a subtable of (bits - 16) index bits at `value`.
function buildTable(lengths, n) {
  const count = new Int32Array(16);
  let nonzero = 0, single = -1;
  for (let s = 0; s < n; s++) if (lengths[s]) { count[lengths[s]]++; nonzero++; single = s; }
  if (nonzero === 1) {
    const t = new Int32Array(256);
    t.fill(single);
    return t;
  }
  const offs = new Int32Array(17);
  for (let l = 1; l < 16; l++) offs[l + 1] = offs[l] + count[l];
  const sorted = new Int32Array(nonzero);
  for (let s = 0; s < n; s++) if (lengths[s]) sorted[offs[lengths[s]]++] = s;
  // canonical codes, reversed
  const revCodes = new Int32Array(nonzero), lens = new Int32Array(nonzero);
  let code = 0, k = 0;
  for (let l = 1; l < 16; l++) {
    for (let c = 0; c < count[l]; c++, k++) {
      let r = 0, x = code;
      for (let b = 0; b < l; b++) { r = (r << 1) | (x & 1); x >>= 1; }
      revCodes[k] = r; lens[k] = l;
      code++;
    }
    code <<= 1;
  }
  const subMax = new Int32Array(256);
  for (let i = 0; i < nonzero; i++) {
    if (lens[i] > 8) { const p = revCodes[i] & 255; if (lens[i] > subMax[p]) subMax[p] = lens[i]; }
  }
  let size = 256;
  const subBase = new Int32Array(256);
  for (let p = 0; p < 256; p++) if (subMax[p]) { subBase[p] = size; size += 1 << (subMax[p] - 8); }
  const t = new Int32Array(size);
  for (let p = 0; p < 256; p++) if (subMax[p]) t[p] = ((16 + subMax[p] - 8) << 20) | subBase[p];
  for (let i = 0; i < nonzero; i++) {
    const l = lens[i], r = revCodes[i], sym = sorted[i];
    if (l <= 8) {
      for (let j = r; j < 256; j += 1 << l) t[j] = (l << 20) | sym;
    } else {
      const p = r & 255, sb = subMax[p] - 8, base = subBase[p];
      for (let j = r >>> 8; j < (1 << sb); j += 1 << (l - 8)) t[base + j] = ((l - 8) << 20) | sym;
    }
  }
  return t;
}

/**
 * Decompress a Brotli stream.
 * @returns {{ data: Uint8Array, consumed: number, info: { windowBits: number, metaBlocks: number } }}
 */
export function brotliDecompress(bytes, { maxOutput = DEFAULT_LIMIT } = {}) {
  const data = bytes;
  const len = data.length;
  let pos = 0, val = 0, bitCount = 0;
  const out = new OutBuf(maxOutput, Math.min(maxOutput, Math.max(65536, len * 4)));
  let metaBlocks = 0;

  const bitPos = () => pos * 8 - bitCount;
  const err = (msg) => {
    const bp = Math.min(bitPos(), len * 8);
    throw new CompressError(`${msg} at input offset ${bp >> 3} (0x${(bp >> 3).toString(16)}), bit ${bp & 7}, meta-block ${metaBlocks}`, bp >> 3);
  };
  const truncated = () => {
    throw new CompressError(`truncated input: stream ends at offset ${len} (0x${len.toString(16)}) inside meta-block ${metaBlocks} after ${out.pos} output bytes`, len);
  };
  function fill() {
    while (bitCount <= 24) {
      if (pos < len) val |= data[pos] << bitCount;
      else if (pos > len + 8) truncated();
      pos++;
      bitCount += 8;
    }
  }
  function bits(n) {
    if (bitCount < n) fill();
    const v = val & ((1 << n) - 1);
    val >>>= n; bitCount -= n;
    return v;
  }
  function sym(t) {
    if (bitCount < 15) fill();
    let e = t[val & 255];
    let l = e >>> 20;
    if (l > 15) {
      val >>>= 8; bitCount -= 8;
      e = t[(e & 0xfffff) + (val & ((1 << (l - 16)) - 1))];
      l = e >>> 20;
    }
    val >>>= l; bitCount -= l;
    return e & 0xfffff;
  }
  function checkEnd() {
    if (bitPos() > len * 8) truncated();
  }
  // Move to the next byte boundary; padding bits must be zero.
  function alignZero(what) {
    const pad = bitCount & 7;
    if (pad && bits(pad) !== 0) err(`non-zero padding bits ${what}`);
    checkEnd();
    pos -= bitCount >> 3;
    val = 0; bitCount = 0;
  }

  function readPrefixCode(alphabetSize) {
    const lengths = new Uint8Array(alphabetSize);
    const hskip = bits(2);
    if (hskip === 1) {
      let abits = 0;
      while ((1 << abits) < alphabetSize) abits++;
      const nsym = bits(2) + 1;
      const syms = [];
      for (let i = 0; i < nsym; i++) {
        const s = bits(abits);
        if (s >= alphabetSize) err(`simple prefix code symbol ${s} outside alphabet of ${alphabetSize}`);
        if (syms.includes(s)) err(`duplicate symbol ${s} in simple prefix code`);
        syms.push(s);
      }
      if (nsym === 1) lengths[syms[0]] = 1; // single symbol, zero-bit code (buildTable handles)
      else if (nsym === 2) { lengths[syms[0]] = 1; lengths[syms[1]] = 1; }
      else if (nsym === 3) { lengths[syms[0]] = 1; lengths[syms[1]] = 2; lengths[syms[2]] = 2; }
      else if (bits(1)) { lengths[syms[0]] = 1; lengths[syms[1]] = 2; lengths[syms[2]] = 3; lengths[syms[3]] = 3; }
      else { for (const s of syms) lengths[s] = 2; }
      checkEnd();
      return buildTable(lengths, alphabetSize);
    }
    // complex prefix code
    const clLens = new Uint8Array(18);
    let space = 32, num = 0;
    for (let i = hskip; i < 18; i++) {
      if (bitCount < 4) fill();
      const v4 = val & 15;
      let v, nb;
      if ((v4 & 3) === 0) { v = 0; nb = 2; }
      else if ((v4 & 3) === 2) { v = 3; nb = 2; }
      else if ((v4 & 3) === 1) { v = 4; nb = 2; }
      else if ((v4 & 7) === 3) { v = 2; nb = 3; }
      else if (v4 === 7) { v = 1; nb = 4; }
      else { v = 5; nb = 4; }
      val >>>= nb; bitCount -= nb;
      clLens[CL_ORDER[i]] = v;
      if (v) { space -= 32 >> v; num++; if (space <= 0) break; }
    }
    if (!(num === 1 || space === 0)) err('invalid code length code lengths (Kraft sum is not complete)');
    const clTable = buildTable(clLens, 18);
    let symbol = 0, prev = 8, repeat = 0, repeatLen = 0;
    space = 32768;
    while (symbol < alphabetSize && space > 0) {
      const c = sym(clTable);
      if (c < 16) {
        repeat = 0;
        lengths[symbol++] = c;
        if (c) { prev = c; space -= 32768 >> c; }
      } else {
        const extra = c === 16 ? 2 : 3;
        const newLen = c === 16 ? prev : 0;
        if (repeatLen !== newLen) { repeat = 0; repeatLen = newLen; }
        const old = repeat;
        if (repeat > 0) { repeat -= 2; repeat <<= extra; }
        repeat += bits(extra) + 3;
        const delta = repeat - old;
        if (symbol + delta > alphabetSize) err(`code length repeat runs past the alphabet size ${alphabetSize}`);
        for (let i = 0; i < delta; i++) lengths[symbol++] = repeatLen;
        if (repeatLen) space -= delta * (32768 >> repeatLen);
      }
    }
    if (space !== 0) err('invalid prefix code: code lengths do not form a complete code');
    checkEnd();
    return buildTable(lengths, alphabetSize);
  }

  function readVarCount() { // NBLTYPES / NTREES: 1..256
    if (!bits(1)) return 1;
    const n = bits(3);
    if (n === 0) return 2;
    return (1 << n) + bits(n) + 1;
  }

  function readBlockLen(t) {
    const c = sym(t);
    return BC_BASE[c] + bits(BC_EXTRA[c]);
  }

  function readContextMap(size, ntrees) {
    const map = new Uint8Array(size);
    let rlemax = 0;
    if (bits(1)) rlemax = bits(4) + 1;
    const t = readPrefixCode(ntrees + rlemax);
    for (let i = 0; i < size;) {
      const s = sym(t);
      if (s === 0) { map[i++] = 0; }
      else if (s <= rlemax) {
        const reps = (1 << s) + bits(s);
        if (i + reps > size) err(`context map zero run of ${reps} exceeds map size ${size}`);
        i += reps;
      } else {
        map[i++] = s - rlemax;
      }
      if ((i & 63) === 0) checkEnd();
    }
    if (bits(1)) {
      const mtf = new Uint8Array(256);
      for (let i = 0; i < 256; i++) mtf[i] = i;
      for (let i = 0; i < size; i++) {
        let idx = map[i];
        const v = mtf[idx];
        map[i] = v;
        for (; idx; --idx) mtf[idx] = mtf[idx - 1];
        mtf[0] = v;
      }
    }
    for (let i = 0; i < size; i++) if (map[i] >= ntrees) err(`context map value ${map[i]} not below tree count ${ntrees}`);
    checkEnd();
    return map;
  }

  // --- stream header ---
  if (len === 0) throw new CompressError('empty input: no Brotli stream at input offset 0', 0);
  let wbits;
  if (!bits(1)) wbits = 16;
  else {
    const n = bits(3);
    if (n) wbits = 17 + n;
    else {
      const m = bits(3);
      if (m === 1) err('large-window Brotli (non-RFC 7932 extension) is not supported');
      wbits = m ? 8 + m : 17;
    }
  }
  const windowSize = (1 << wbits) - 16;
  let d0 = 4, d1 = 11, d2 = 15, d3 = 16;
  let dict = null;

  for (;;) {
    out.inOffset = pos;
    const isLast = bits(1);
    if (isLast && bits(1)) { metaBlocks++; alignZero('after the last empty meta-block'); break; }
    const mn = bits(2);
    if (mn === 3) {
      // metadata block
      if (bits(1)) err('reserved bit in metadata meta-block header is not zero');
      const skipBytes = bits(2);
      let skipLen = 0;
      for (let i = 0; i < skipBytes; i++) {
        const b = bits(8);
        if (i + 1 === skipBytes && skipBytes > 1 && b === 0) err('metadata length has a zero most significant byte');
        skipLen |= b << (8 * i);
      }
      if (skipBytes) skipLen += 1;
      alignZero('before metadata');
      if (pos + skipLen > len) truncated();
      pos += skipLen;
      metaBlocks++;
      if (isLast) break;
      continue;
    }
    const nibbles = mn + 4;
    let mlen = 0;
    for (let i = 0; i < nibbles; i++) {
      const nb = bits(4);
      if (i + 1 === nibbles && nibbles > 4 && nb === 0) err('meta-block length has a zero most significant nibble');
      mlen |= nb << (4 * i);
    }
    mlen += 1;
    metaBlocks++;
    if (!isLast && bits(1)) {
      alignZero('before uncompressed meta-block');
      if (pos + mlen > len) truncated();
      out.pushBytes(data, pos, pos + mlen);
      pos += mlen;
      continue;
    }

    // block categories: 0 literal, 1 insert-and-copy, 2 distance
    const nTypes = [1, 1, 1], typeTree = [null, null, null], countTree = [null, null, null];
    const blen = [1 << 24, 1 << 24, 1 << 24], cur = [0, 0, 0], prv = [1, 1, 1];
    for (let c = 0; c < 3; c++) {
      nTypes[c] = readVarCount();
      if (nTypes[c] >= 2) {
        typeTree[c] = readPrefixCode(nTypes[c] + 2);
        countTree[c] = readPrefixCode(26);
        blen[c] = readBlockLen(countTree[c]);
      }
    }
    const npostfix = bits(2);
    const ndirect = bits(4) << npostfix;
    const postfixMask = (1 << npostfix) - 1;
    const cmode = new Uint8Array(nTypes[0]);
    for (let i = 0; i < nTypes[0]; i++) cmode[i] = bits(2);
    const ntreesL = readVarCount();
    const cmapL = ntreesL >= 2 ? readContextMap(64 * nTypes[0], ntreesL) : new Uint8Array(64 * nTypes[0]);
    const ntreesD = readVarCount();
    const cmapD = ntreesD >= 2 ? readContextMap(4 * nTypes[2], ntreesD) : new Uint8Array(4 * nTypes[2]);
    const litTrees = new Array(ntreesL);
    for (let i = 0; i < ntreesL; i++) litTrees[i] = readPrefixCode(256);
    const icTrees = new Array(nTypes[1]);
    for (let i = 0; i < nTypes[1]; i++) icTrees[i] = readPrefixCode(704);
    const distAlpha = 16 + ndirect + (48 << npostfix);
    const distTrees = new Array(ntreesD);
    for (let i = 0; i < ntreesD; i++) distTrees[i] = readPrefixCode(distAlpha);

    const switchBlock = (c) => {
      const s = sym(typeTree[c]);
      let t;
      if (s === 0) t = prv[c];
      else if (s === 1) t = cur[c] + 1 >= nTypes[c] ? 0 : cur[c] + 1;
      else t = s - 2;
      if (t >= nTypes[c]) err(`block type ${t} not below block type count ${nTypes[c]}`);
      prv[c] = cur[c]; cur[c] = t;
      blen[c] = readBlockLen(countTree[c]);
    };

    const end = out.pos + mlen;
    let litType = 0, litMode = cmode[0], litBase = 0;
    while (out.pos < end) {
      if (blen[1] === 0) switchBlock(1);
      blen[1]--;
      const code = sym(icTrees[cur[1]]);
      const cell = code >> 6;
      const insCode = CELL_INS[cell] + ((code >> 3) & 7);
      const cpyCode = CELL_CPY[cell] + (code & 7);
      const ilen = INS_BASE[insCode] + bits(INS_EXTRA[insCode]);
      const clen = CPY_BASE[cpyCode] + bits(CPY_EXTRA[cpyCode]);
      if (out.pos + ilen > end) err(`insert length ${ilen} exceeds the meta-block's remaining ${end - out.pos} bytes`);
      if (ilen) {
        out.ensure(ilen);
        const buf = out.buf;
        let p = out.pos;
        let p1 = p > 0 ? buf[p - 1] : 0, p2 = p > 1 ? buf[p - 2] : 0;
        if (cur[0] !== litType) { litType = cur[0]; litMode = cmode[litType]; litBase = litType << 6; }
        for (let i = 0; i < ilen; i++) {
          if (blen[0] === 0) {
            switchBlock(0);
            litType = cur[0]; litMode = cmode[litType]; litBase = litType << 6;
          }
          blen[0]--;
          let ctx;
          if (litMode === 0) ctx = p1 & 63;
          else if (litMode === 1) ctx = p1 >> 2;
          else if (litMode === 2) ctx = LUT0[p1] | LUT1[p2];
          else ctx = (LUT2[p1] << 3) | LUT2[p2];
          const b = sym(litTrees[cmapL[litBase + ctx]]);
          buf[p++] = b;
          p2 = p1; p1 = b;
        }
        out.pos = p;
      }
      checkEnd();
      if (out.pos >= end) break;

      let dist, dcode;
      if (code < 128) { dcode = 0; dist = d0; }
      else {
        if (blen[2] === 0) switchBlock(2);
        blen[2]--;
        const dctx = clen > 4 ? 3 : clen - 2;
        dcode = sym(distTrees[cmapD[(cur[2] << 2) + dctx]]);
        if (dcode < 16) {
          switch (dcode) {
            case 0: dist = d0; break;
            case 1: dist = d1; break;
            case 2: dist = d2; break;
            case 3: dist = d3; break;
            case 4: dist = d0 - 1; break;
            case 5: dist = d0 + 1; break;
            case 6: dist = d0 - 2; break;
            case 7: dist = d0 + 2; break;
            case 8: dist = d0 - 3; break;
            case 9: dist = d0 + 3; break;
            case 10: dist = d1 - 1; break;
            case 11: dist = d1 + 1; break;
            case 12: dist = d1 - 2; break;
            case 13: dist = d1 + 2; break;
            case 14: dist = d1 - 3; break;
            default: dist = d1 + 3; break;
          }
          if (dist <= 0) err(`distance short code ${dcode} resolves to non-positive distance ${dist}`);
        } else if (dcode < 16 + ndirect) {
          dist = dcode - 15;
        } else {
          const x = dcode - ndirect - 16;
          const ndistbits = 1 + (x >> (npostfix + 1));
          const hcode = x >> npostfix;
          const lcode = x & postfixMask;
          const offset = ((2 + (hcode & 1)) << ndistbits) - 4;
          dist = ((offset + bits(ndistbits)) << npostfix) + lcode + ndirect + 1;
        }
      }
      const maxDist = out.pos < windowSize ? out.pos : windowSize;
      if (dist <= maxDist) {
        if (dcode !== 0) { d3 = d2; d2 = d1; d1 = d0; d0 = dist; }
        if (out.pos + clen > end) err(`copy length ${clen} exceeds the meta-block's remaining ${end - out.pos} bytes`);
        out.copy(dist, clen);
      } else {
        if (clen < 4 || clen > 24) err(`static dictionary reference with invalid word length ${clen} (distance ${dist}, window ${maxDist})`);
        const wordId = dist - maxDist - 1;
        const nb = NDBITS[clen];
        const idx = wordId & ((1 << nb) - 1);
        const tid = wordId >> nb;
        if (tid >= TRANSFORMS.length) err(`static dictionary transform ${tid} out of range (distance ${dist})`);
        if (!dict) dict = getDictionary();
        const woff = DOFFSET[clen] + idx * clen;
        const [prefix, type, suffix] = TRANSFORMS[tid];
        let ws = woff, we = woff + clen;
        if (type >= 3 && type <= 11) ws += Math.min(type - 2, clen);
        else if (type >= 12) we -= Math.min(type - 11, clen);
        const word = new Uint8Array(prefix.length + (we - ws) + suffix.length);
        let k = 0;
        for (const b of prefix) word[k++] = b;
        const w0 = k;
        for (let i = ws; i < we; i++) word[k++] = dict[i];
        const wl = k - w0;
        if (type === 1 || type === 2) {
          let i = 0;
          while (i < wl) {
            const q = w0 + i;
            let step;
            if (word[q] < 192) { if (word[q] >= 97 && word[q] <= 122) word[q] ^= 32; step = 1; }
            else if (word[q] < 224) { if (i + 1 < wl) word[q + 1] ^= 32; step = 2; }
            else { if (i + 2 < wl) word[q + 2] ^= 5; step = 3; }
            if (type === 1) break;
            i += step;
          }
        }
        for (const b of suffix) word[k++] = b;
        if (out.pos + k > end) err(`dictionary word of ${k} bytes exceeds the meta-block's remaining ${end - out.pos} bytes`);
        out.pushBytes(word, 0, k);
      }
    }
    if (isLast) { alignZero('after the last meta-block'); break; }
  }
  return { data: out.result(), consumed: pos, info: { windowBits: wbits, metaBlocks } };
}
