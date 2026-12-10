import { hashMd4 } from './hashMd4.js';
import { hmacMd5 } from './hmacMd5.js';

// NT hash (NTOWFv1): MD4 of UTF-16LE password, 16 raw bytes.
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

function utf16leBytes(str) {
  const out = new Uint8Array(str.length * 2);
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    out[i * 2] = c & 0xff;
    out[i * 2 + 1] = (c >> 8) & 0xff;
  }
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex).replace(/[^0-9a-fA-F]/g, '');
  const out = new Uint8Array(Math.floor(clean.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.substr(i * 2, 2), 16);
  return out;
}
function hexFrom(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

// NTOWFv2 = HMAC-MD5(NTHash, Unicode(Uppercase(User) + Domain)). Domain case is preserved.
export async function ntlmv2Key(username, password, domain) {
  const nt = ntHashBytes(String(password));
  const idBytes = utf16leBytes(String(username).toUpperCase() + String(domain));
  return await hmacMd5(nt, idBytes); // hex string
}

/**
 * NetNTLMv2 response (MS-NLMP). Main input is the password.
 * With no serverChallenge, returns just the NTLMv2 key (NTOWFv2) hex.
 * Otherwise returns a deterministic hashcat-style line:
 *   user::DOMAIN:serverChallenge:NTProofStr:blob
 * Blob = 0x01010000 + reserved + timestamp + clientChallenge + reserved + targetInfo + reserved.
 */
export async function hashNtlmv2(password = '', username = '', domain = '', serverChallenge = '', clientChallenge = '', timestamp = 0) {
  // Backward/robust arg handling: all optional, password is the primary input.
  password = password == null ? '' : String(password);
  username = username == null ? '' : String(username);
  domain = domain == null ? '' : String(domain);

  const keyHex = await ntlmv2Key(username, password, domain);

  if (!serverChallenge) {
    return keyHex;
  }

  const keyBytes = hexToBytes(keyHex);
  const serverCh = hexToBytes(serverChallenge).subarray(0, 8);
  const clientCh = clientChallenge ? hexToBytes(clientChallenge).subarray(0, 8) : new Uint8Array(8);

  // Build the blob (temp). Timestamp is a little-endian Windows FILETIME; default 0 for determinism.
  const ts = new Uint8Array(8);
  const tsView = new DataView(ts.buffer);
  tsView.setBigUint64(0, BigInt(timestamp) || 0n, true);

  const targetInfo = new Uint8Array(0); // no AV pairs by default
  const blobParts = [
    new Uint8Array([0x01, 0x01, 0x00, 0x00]), // signature
    new Uint8Array(4),                         // reserved
    ts,                                        // timestamp
    clientCh,                                  // 8-byte client challenge
    new Uint8Array(4),                         // reserved
    targetInfo,                                // target info
    new Uint8Array(4)                          // reserved
  ];
  let blobLen = blobParts.reduce((n, p) => n + p.length, 0);
  const blob = new Uint8Array(blobLen);
  let off = 0;
  for (const p of blobParts) { blob.set(p, off); off += p.length; }

  // NTProofStr = HMAC-MD5(NTLMv2key, serverChallenge || blob)
  const proofInput = new Uint8Array(serverCh.length + blob.length);
  proofInput.set(serverCh, 0);
  proofInput.set(blob, serverCh.length);
  const ntProof = await hmacMd5(keyBytes, proofInput); // hex

  return `${username}::${domain}:${hexFrom(serverCh)}:${ntProof}:${hexFrom(blob)}`;
}
