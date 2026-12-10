// AEAD decrypt input layouts: where the nonce and the tag sit in the blob.
//   nonce_ct_tag   nonce | ciphertext | tag
//   ct_tag         ciphertext | tag            (nonce from the Nonce field)
//   tag_ct         tag | ciphertext            (nonce from the Nonce field)
//   nonce_tag_ct   nonce | tag | ciphertext
// A filled Tag field means the blob carries no tag. Worker-safe.

import { readField } from './paramBytes.js';

export const AEAD_LAYOUTS = ['nonce_ct_tag', 'ct_tag', 'tag_ct', 'nonce_tag_ct'];

const LAYOUT_NAME = { nonce_ct_tag: 'nonce|ciphertext|tag', ct_tag: 'ciphertext|tag', tag_ct: 'tag|ciphertext', nonce_tag_ct: 'nonce|tag|ciphertext' };

/** Whole number in [min, max] or an error naming the field. */
export function boundedInt(v, dflt, min, max, label) {
  const n = v === undefined || v === null || v === '' ? dflt : Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw new Error(`${label} must be a whole number from ${min} to ${max}; got ${v}`);
  return n;
}

/**
 * Split a blob per layout into { nonce, ct, tag }.
 * opts: { nonceSize, tagSize, fieldNonce (bytes|null), fieldTag (bytes|null), alg, nonceOptional }
 */
export function splitAead(blob, layout, opts) {
  const { nonceSize, tagSize, fieldNonce = null, fieldTag = null, alg = 'AEAD', nonceOptional = false } = opts;
  const L = String(layout || 'ct_tag');
  if (!AEAD_LAYOUTS.includes(L)) throw new Error(`Unknown layout "${layout}" (use ${AEAD_LAYOUTS.join(', ')})`);
  const hasNonce = L.startsWith('nonce');
  const T = fieldTag && fieldTag.length ? 0 : tagSize;
  const N = hasNonce ? nonceSize : 0;
  if (blob.length < N + T) {
    throw new Error(`Input is ${blob.length} bytes - too short for ${LAYOUT_NAME[L]} with a ${N ? `${N}-byte nonce and a ` : ''}${T}-byte tag (check Layout, Nonce size and Tag size)`);
  }
  let nonce = fieldNonce && fieldNonce.length ? fieldNonce : null;
  if (hasNonce) {
    const inBlob = blob.subarray(0, N);
    if (nonce && (nonce.length !== N || nonce.some((b, i) => b !== inBlob[i]))) {
      throw new Error(`The Nonce field differs from the nonce in the input (Layout ${LAYOUT_NAME[L]}); clear the Nonce field or change Layout`);
    }
    nonce = inBlob;
  } else if (!nonce && !nonceOptional) {
    throw new Error(`Nonce is required: fill the Nonce field or pick a Layout that starts with the nonce`);
  }
  const rest = blob.subarray(N);
  let ct;
  let tag;
  if (L === 'nonce_ct_tag' || L === 'ct_tag') { ct = rest.subarray(0, rest.length - T); tag = T ? rest.subarray(rest.length - T) : fieldTag; }
  else { tag = T ? rest.subarray(0, T) : fieldTag; ct = rest.subarray(T); }
  if (tag.length !== tagSize) throw new Error(`Tag is ${tag.length} bytes; ${alg} with Tag size ${tagSize} needs ${tagSize}`);
  return { nonce, ct, tag };
}

/** ciphertext || tag (the form AEAD libraries decrypt). */
export function ctTag(ct, tag) {
  const out = new Uint8Array(ct.length + tag.length);
  out.set(ct, 0); out.set(tag, ct.length);
  return out;
}

/** Tag field bytes (format control; hex default). */
export function tagFieldBytes(tag, tagFormat, tagSize, alg) {
  return readField(tag, tagFormat || 'hex', { label: 'Tag', alg, sizes: [tagSize] });
}
