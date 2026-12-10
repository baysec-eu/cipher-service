// "Send to" bus: hand a value (text or bytes, with a suggested name and type)
// from any view to another view. Plain module, no React; tested in
// tests/shell.test.mjs.
//
//   import { sendTo } from '../lib/shared/sendTo.js';
//   sendTo('files', bytes, { name: 'carved.zip', type: 'application/zip', source: 'steganography' });
//
// The shell (App.jsx) listens with onSend(), makes the target view active and
// passes the message to it as its `incoming` prop ({ ...message } with a fresh
// `at`), so the view loads it as its current input / file. A message sent
// before anybody listens stays pending per target (takePending()).

export const SEND_TARGETS = [
  { id: 'workbench', label: 'Workbench input', tab: 'encoder' },
  { id: 'files', label: 'Files', tab: 'binary' },
  { id: 'data', label: 'Data', tab: 'structured' },
  { id: 'steganography', label: 'Steganography', tab: 'steganography' },
  { id: 'substitution', label: 'Substitution', tab: 'substitution', textOnly: true }, // ciphertext: text only
];

const byId = Object.fromEntries(SEND_TARGETS.map((t) => [t.id, t]));
export const targetById = (id) => byId[id] || null;
/** Send target that a top-level view tab receives as (null for views that are not targets). */
export const targetForTab = (tab) => (SEND_TARGETS.find((t) => t.tab === tab) || {}).id || null;

const isBlob = (v) => typeof Blob !== 'undefined' && v instanceof Blob;
const utf8 = (s) => new TextEncoder().encode(s);

/**
 * Normalise anything sendable into a message body:
 *   { kind: 'text', text }            strings
 *   { kind: 'bytes', bytes }          Uint8Array, ArrayBuffer, typed arrays, pipeline bytes values ({ bytes })
 *   { kind: 'file', file }            Blob / File (read lazily by the receiver)
 * plus { name, type, source, label } from meta (name/type default from the value).
 */
export function toSendValue(value, meta = {}) {
  let body;
  if (typeof value === 'string') body = { kind: 'text', text: value };
  else if (value instanceof Uint8Array) body = { kind: 'bytes', bytes: value };
  else if (value instanceof ArrayBuffer) body = { kind: 'bytes', bytes: new Uint8Array(value) };
  else if (ArrayBuffer.isView(value)) body = { kind: 'bytes', bytes: new Uint8Array(value.buffer, value.byteOffset, value.byteLength) };
  else if (isBlob(value)) body = { kind: 'file', file: value };
  else if (value && value.bytes instanceof Uint8Array) body = { kind: 'bytes', bytes: value.bytes };
  else if (value == null) throw new Error('Nothing to send');
  else body = { kind: 'text', text: String(value) };
  const name = meta.name || (body.kind === 'file' && value.name) || (value && typeof value === 'object' && value.name) || '';
  const type = meta.type || (body.kind === 'file' && value.type) || (value && typeof value === 'object' && value.mime) || (body.kind === 'text' ? 'text/plain' : 'application/octet-stream');
  return { ...body, name: name || (body.kind === 'text' ? 'text.txt' : 'data.bin'), type, source: meta.source || '', label: meta.label || '' };
}

/** Byte length of a message (text counted as UTF-8). */
export function sendSize(msg) {
  if (!msg) return 0;
  if (msg.kind === 'bytes') return msg.bytes.length;
  if (msg.kind === 'file') return msg.file.size;
  return utf8(msg.text).length;
}

/** The message as bytes (async because a file is read lazily). */
export async function sendBytes(msg) {
  if (msg.kind === 'bytes') return msg.bytes;
  if (msg.kind === 'file') return new Uint8Array(await msg.file.arrayBuffer());
  return utf8(msg.text);
}

/** The message as text when it is clean UTF-8 (no NUL bytes), else null. */
export async function sendText(msg) {
  if (msg.kind === 'text') return msg.text;
  const b = await sendBytes(msg);
  if (b.includes(0)) return null;
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { return null; }
}

/** The message as a File (name and type kept), for views that take a File. */
export function sendFile(msg) {
  if (msg.kind === 'file' && typeof File !== 'undefined' && msg.file instanceof File) return msg.file;
  const part = msg.kind === 'text' ? msg.text : msg.kind === 'bytes' ? msg.bytes : msg.file;
  return new File([part], msg.name, { type: msg.type });
}

// ---- the bus ----------------------------------------------------------------

const listeners = new Set();
const pending = new Map(); // target -> last message nobody consumed yet
let seq = 0;

/**
 * Publish `value` to `target` ('workbench' | 'files' | 'data' | 'steganography' | 'substitution').
 * Substitution is text only: UTF-8 bytes are decoded, binary values and Blobs throw.
 * Returns the message. Throws on an unknown target or an empty value.
 */
export function sendTo(target, value, meta = {}) {
  if (!byId[target]) throw new Error(`Unknown send target: ${target}`);
  let body = toSendValue(value, meta);
  if (byId[target].textOnly && body.kind !== 'text') {
    // text-only targets take bytes that are clean UTF-8 (no NUL); anything else is refused
    let text = null;
    if (body.kind === 'bytes' && !body.bytes.includes(0)) { try { text = new TextDecoder('utf-8', { fatal: true }).decode(body.bytes); } catch { text = null; } }
    if (text == null) throw new Error(`${byId[target].label} takes text; this value is binary`);
    body = { ...body, kind: 'text', text, bytes: undefined, type: 'text/plain' };
  }
  const msg = { ...body, target, id: ++seq, at: Date.now() };
  pending.set(target, msg);
  for (const fn of [...listeners]) {
    try { fn(msg); } catch (e) { console.error('sendTo listener failed', e); } // eslint-disable-line no-console
  }
  return msg;
}

/** Listen to every message (the shell does this). Returns an unsubscribe function. */
export function onSend(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

/** Message waiting for `target`, removed from the queue. */
export function takePending(target) {
  const m = pending.get(target) || null;
  pending.delete(target);
  return m;
}

/** Message waiting for `target`, left in the queue. */
export const peekPending = (target) => pending.get(target) || null;

/** Mark a message consumed (only if it is still the pending one for its target). */
export function consumed(msg) {
  if (msg && pending.get(msg.target) === msg) pending.delete(msg.target);
}

/** Test helper: drop all listeners and pending messages. */
export function _resetBus() { listeners.clear(); pending.clear(); seq = 0; }
