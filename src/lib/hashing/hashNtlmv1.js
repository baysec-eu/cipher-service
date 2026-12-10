import { hashMd4 } from './hashMd4.js';
import { hashLm, desEncrypt, createDesKey } from './hashLm.js';

// NT hash: MD4 of UTF-16LE encoded password, returned as 16 raw bytes.
function ntHashBytes(password) {
  const utf16le = new Uint8Array(password.length * 2);
  for (let i = 0; i < password.length; i++) {
    const code = password.charCodeAt(i);
    utf16le[i * 2] = code & 0xff;
    utf16le[i * 2 + 1] = (code >> 8) & 0xff;
  }
  const hex = hashMd4(utf16le);
  return new Uint8Array(hex.match(/.{2}/g).map(b => parseInt(b, 16)));
}

function hexToBytes(hex) {
  const clean = String(hex).replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// DESL: pad a 16-byte key to 21 bytes, split into three 7-byte DES keys, and DES-encrypt
// the 8-byte challenge with each, concatenating the three 8-byte outputs into 24 bytes.
// This is the NTLMv1 / LMv1 response construction (MS-NLMP).
function desl(keyBytes, challenge8) {
  const padded = new Uint8Array(21);
  padded.set(keyBytes.subarray(0, 16));
  const out = new Uint8Array(24);
  for (let i = 0; i < 3; i++) {
    const chunk = Array.from(padded.subarray(i * 7, i * 7 + 7));
    const desKey = createDesKey(chunk);
    const enc = desEncrypt(Array.from(challenge8), desKey);
    out.set(enc, i * 8);
  }
  return out;
}

/**
 * NetNTLMv1 response (MS-NLMP). The main input is the password.
 * @returns {string} hashcat-style line: user::DOMAIN:LMresponse:NTresponse:serverChallenge
 */
export function hashNtlmv1(password = '', username = '', domain = '', challenge = '') {
  password = password == null ? '' : String(password);
  username = username == null ? '' : String(username);
  domain = domain == null ? '' : String(domain);
  challenge = (challenge == null || challenge === '') ? '1122334455667788' : String(challenge);

  const challenge8 = hexToBytes(challenge).subarray(0, 8);

  const ntResp = desl(ntHashBytes(password), challenge8);
  const lmResp = desl(hexToBytes(hashLm(password)), challenge8);

  return `${username}::${domain}:${bytesToHex(lmResp)}:${bytesToHex(ntResp)}:${challenge}`;
}

// Return just the 24-byte NT response as hex (handy for verification against MS-NLMP vectors).
export function ntlmv1NtResponse(password, challenge) {
  const challenge8 = hexToBytes(challenge).subarray(0, 8);
  return bytesToHex(desl(ntHashBytes(String(password)), challenge8));
}
