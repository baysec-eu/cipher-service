// bcrypt_pbkdf (OpenBSD), the KDF of encrypted OpenSSH private keys
// (openssh-key-v1, kdfname "bcrypt"). From scratch on the repo's Blowfish
// tables and @noble SHA-512. Verified against keys made by ssh-keygen
// (tests/keyFamilies.test.mjs).

import { sha512 } from '@noble/hashes/sha2.js';
import { BLOWFISH_P_INIT, BLOWFISH_S_INIT } from '../cipher/blowfishFixed.js';

function newState() {
  return { P: Uint32Array.from(BLOWFISH_P_INIT), S: BLOWFISH_S_INIT.map((s) => Uint32Array.from(s)) };
}
function F(st, x) {
  const S = st.S;
  return ((((S[0][x >>> 24] + S[1][(x >>> 16) & 0xff]) >>> 0) ^ S[2][(x >>> 8) & 0xff]) + S[3][x & 0xff]) >>> 0;
}
function encipher(st, lr) {
  let l = lr[0], r = lr[1];
  const P = st.P;
  l ^= P[0];
  for (let i = 1; i <= 16; i += 2) {
    r ^= F(st, l) ^ P[i];
    l ^= F(st, r) ^ P[i + 1];
  }
  lr[0] = (r ^ P[17]) >>> 0;
  lr[1] = l >>> 0;
}
function streamToWord(data, pos) {
  let w = 0;
  for (let i = 0; i < 4; i++) { w = ((w << 8) | data[pos.j]) >>> 0; pos.j = (pos.j + 1) % data.length; }
  return w;
}
function expandState(st, data, key) {
  const kp = { j: 0 };
  for (let i = 0; i < 18; i++) st.P[i] = (st.P[i] ^ streamToWord(key, kp)) >>> 0;
  const dp = { j: 0 };
  const lr = new Uint32Array(2);
  for (let i = 0; i < 18; i += 2) {
    lr[0] ^= streamToWord(data, dp); lr[1] ^= streamToWord(data, dp);
    encipher(st, lr); st.P[i] = lr[0]; st.P[i + 1] = lr[1];
  }
  for (let s = 0; s < 4; s++) for (let i = 0; i < 256; i += 2) {
    lr[0] ^= streamToWord(data, dp); lr[1] ^= streamToWord(data, dp);
    encipher(st, lr); st.S[s][i] = lr[0]; st.S[s][i + 1] = lr[1];
  }
}
function expand0(st, key) {
  const kp = { j: 0 };
  for (let i = 0; i < 18; i++) st.P[i] = (st.P[i] ^ streamToWord(key, kp)) >>> 0;
  const lr = new Uint32Array(2);
  for (let i = 0; i < 18; i += 2) { encipher(st, lr); st.P[i] = lr[0]; st.P[i + 1] = lr[1]; }
  for (let s = 0; s < 4; s++) for (let i = 0; i < 256; i += 2) { encipher(st, lr); st.S[s][i] = lr[0]; st.S[s][i + 1] = lr[1]; }
}
const MAGIC = new TextEncoder().encode('OxychromaticBlowfishSwatDynamite');
function bcryptHash(sha2pass, sha2salt) {
  const st = newState();
  expandState(st, sha2salt, sha2pass);
  for (let i = 0; i < 64; i++) { expand0(st, sha2salt); expand0(st, sha2pass); }
  const cp = { j: 0 };
  const cdata = new Uint32Array(8);
  for (let i = 0; i < 8; i++) cdata[i] = streamToWord(MAGIC, cp);
  const lr = new Uint32Array(2);
  for (let i = 0; i < 64; i++) {
    for (let j = 0; j < 8; j += 2) { lr[0] = cdata[j]; lr[1] = cdata[j + 1]; encipher(st, lr); cdata[j] = lr[0]; cdata[j + 1] = lr[1]; }
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 8; i++) {
    out[4 * i + 3] = cdata[i] >>> 24; out[4 * i + 2] = (cdata[i] >>> 16) & 0xff;
    out[4 * i + 1] = (cdata[i] >>> 8) & 0xff; out[4 * i] = cdata[i] & 0xff;
  }
  return out;
}

export function bcryptPbkdf(password, salt, keyLen, rounds) {
  if (rounds < 1) throw new Error('bcrypt_pbkdf: rounds must be >= 1');
  if (rounds > 1000) throw new Error('bcrypt_pbkdf: refusing more than 1000 rounds');
  const pass = typeof password === 'string' ? new TextEncoder().encode(password) : password;
  const stride = Math.ceil(keyLen / 32);
  const amt = Math.ceil(keyLen / stride);
  const key = new Uint8Array(keyLen);
  const sha2pass = sha512(pass);
  const countsalt = new Uint8Array(salt.length + 4);
  countsalt.set(salt);
  let remaining = keyLen;
  for (let count = 1; remaining > 0; count++) {
    countsalt[salt.length] = (count >>> 24) & 0xff; countsalt[salt.length + 1] = (count >>> 16) & 0xff;
    countsalt[salt.length + 2] = (count >>> 8) & 0xff; countsalt[salt.length + 3] = count & 0xff;
    let tmp = bcryptHash(sha2pass, sha512(countsalt));
    const out = tmp.slice();
    for (let i = 1; i < rounds; i++) {
      tmp = bcryptHash(sha2pass, sha512(tmp));
      for (let j = 0; j < 32; j++) out[j] ^= tmp[j];
    }
    const n = Math.min(amt, remaining);
    let i = 0;
    for (; i < n; i++) {
      const dest = i * stride + (count - 1);
      if (dest >= keyLen) break;
      key[dest] = out[i];
    }
    remaining -= i;
  }
  return key;
}
