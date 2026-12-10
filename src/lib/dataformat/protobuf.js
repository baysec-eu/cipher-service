// Protobuf wire-format decoding (schemaless, like `protoc --decode_raw`) plus a
// standalone base-128 varint (LEB128) encode/decode pair.
//
// From-scratch wire parsing. Browser-safe (no Node APIs). BigInt is used for
// 64-bit varints so large field values stay exact.
//
// Vector: hex 089601 -> field 1 (varint) = 150.

// ---- hex / base64 input helpers --------------------------------------------

function toBytes(input) {
  const s = String(input || '').trim();
  if (s === '') return new Uint8Array(0);
  // Pure hex (optionally spaced / 0x-prefixed)?
  const hex = s.replace(/^0x/i, '').replace(/\s+/g, '');
  if (/^[0-9a-fA-F]+$/.test(hex) && hex.length % 2 === 0) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
    return out;
  }
  // Fall back to base64.
  try {
    const bin = atob(s.replace(/\s+/g, ''));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    throw new Error('Input must be hex or base64');
  }
}

function bytesToHex(bytes, start, end) {
  let s = '';
  for (let i = start; i < end; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

function isPrintable(bytes, start, end) {
  if (end <= start) return false;
  for (let i = start; i < end; i++) {
    const b = bytes[i];
    // allow tab/newline/carriage-return and printable ASCII
    if (b === 9 || b === 10 || b === 13) continue;
    if (b < 0x20 || b > 0x7e) {
      // permit valid UTF-8 continuation heuristically: bail to non-printable
      return false;
    }
  }
  return true;
}

// ---- varint (LEB128, unsigned base-128) ------------------------------------

// Decode an unsigned varint starting at offset. Returns { value(BigInt), next }.
function readVarint(bytes, offset) {
  let shift = 0n;
  let result = 0n;
  let pos = offset;
  while (pos < bytes.length) {
    const b = bytes[pos++];
    result |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) return { value: result, next: pos };
    shift += 7n;
    if (shift > 70n) throw new Error('Varint too long (malformed)');
  }
  throw new Error('Truncated varint');
}

// Encode an unsigned BigInt as a base-128 varint (Uint8Array).
function encodeVarint(valueBig) {
  if (valueBig < 0n) throw new Error('Unsigned varint cannot encode a negative value');
  const out = [];
  let v = valueBig;
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) b |= 0x80;
    out.push(b);
  } while (v > 0n);
  return new Uint8Array(out);
}

// Public: varint_encode. Input is a decimal (or 0x-hex) integer string.
export function varintEncode(input) {
  const s = String(input || '').trim();
  if (s === '') throw new Error('Provide an integer to encode');
  let big;
  try {
    big = s.toLowerCase().startsWith('0x') ? BigInt(s) : BigInt(s);
  } catch {
    throw new Error('Input must be an integer');
  }
  const bytes = encodeVarint(big);
  return bytesToHex(bytes, 0, bytes.length);
}

// Public: varint_decode. Input is hex bytes of one varint. Returns decimal.
export function varintDecode(input) {
  const bytes = toBytes(input);
  if (bytes.length === 0) throw new Error('Provide hex bytes of a varint');
  const { value, next } = readVarint(bytes, 0);
  if (next !== bytes.length) {
    return `${value.toString()}  (consumed ${next}/${bytes.length} bytes; ${bytes.length - next} trailing)`;
  }
  return value.toString();
}

// zigzag decode for sint32/sint64 interpretation hint
function zigzag(valueBig) {
  return (valueBig >> 1n) ^ -(valueBig & 1n);
}

// ---- schemaless message decode ---------------------------------------------

const WIRE_NAMES = { 0: 'varint', 1: 'i64', 2: 'len', 3: 'sgroup', 4: 'egroup', 5: 'i32' };

function readFixed(bytes, offset, n) {
  if (offset + n > bytes.length) throw new Error(`Truncated fixed${n * 8} field`);
  let v = 0n;
  for (let i = 0; i < n; i++) v |= BigInt(bytes[offset + i]) << BigInt(i * 8); // little-endian on the wire
  return { value: v, next: offset + n };
}

// Parse a message body into an array of field descriptors. Throws on malformed
// structure so the caller can decide whether a length-delimited blob was really
// a nested message.
function parseMessage(bytes, start, end, depth) {
  if (depth > 100) throw new Error('Nesting too deep');
  const fields = [];
  let pos = start;
  while (pos < end) {
    const tag = readVarint(bytes, pos);
    const key = tag.value;
    pos = tag.next;
    const fieldNum = Number(key >> 3n);
    const wireType = Number(key & 7n);
    if (fieldNum === 0) throw new Error('Invalid field number 0');
    if (wireType === 0) {
      const v = readVarint(bytes, pos);
      fields.push({ fieldNum, wireType, varint: v.value });
      pos = v.next;
    } else if (wireType === 1) {
      const v = readFixed(bytes, pos, 8);
      fields.push({ fieldNum, wireType, fixed: v.value, raw: bytesToHex(bytes, pos, pos + 8) });
      pos = v.next;
    } else if (wireType === 5) {
      const v = readFixed(bytes, pos, 4);
      fields.push({ fieldNum, wireType, fixed: v.value, raw: bytesToHex(bytes, pos, pos + 4) });
      pos = v.next;
    } else if (wireType === 2) {
      const len = readVarint(bytes, pos);
      const dataStart = len.next;
      const dataEnd = dataStart + Number(len.value);
      if (dataEnd > end) throw new Error('Length-delimited field overruns message');
      fields.push({ fieldNum, wireType, lenStart: dataStart, lenEnd: dataEnd });
      pos = dataEnd;
    } else {
      // groups (3/4) are deprecated and rare; treat as unparseable
      throw new Error(`Unsupported wire type ${wireType}`);
    }
  }
  if (pos !== end) throw new Error('Trailing bytes in message');
  return fields;
}

function renderFields(bytes, fields, indent, depth) {
  const pad = '  '.repeat(indent);
  const lines = [];
  for (const f of fields) {
    if (f.wireType === 0) {
      const u = f.varint;
      const z = zigzag(u);
      const hint = z < 0n ? `  (zigzag: ${z.toString()})` : '';
      lines.push(`${pad}${f.fieldNum}: ${u.toString()}${hint}`);
    } else if (f.wireType === 1 || f.wireType === 5) {
      lines.push(`${pad}${f.fieldNum}: 0x${f.raw} (${WIRE_NAMES[f.wireType]} = ${f.fixed.toString()})`);
    } else if (f.wireType === 2) {
      // Try to recurse into a nested message.
      let nested = null;
      try {
        nested = parseMessage(bytes, f.lenStart, f.lenEnd, depth + 1);
      } catch {
        nested = null;
      }
      if (nested && nested.length > 0) {
        lines.push(`${pad}${f.fieldNum}: {`);
        lines.push(...renderFields(bytes, nested, indent + 1, depth + 1));
        lines.push(`${pad}}`);
      } else if (isPrintable(bytes, f.lenStart, f.lenEnd)) {
        let str = '';
        for (let i = f.lenStart; i < f.lenEnd; i++) str += String.fromCharCode(bytes[i]);
        lines.push(`${pad}${f.fieldNum}: "${str}"`);
      } else {
        const h = bytesToHex(bytes, f.lenStart, f.lenEnd);
        lines.push(`${pad}${f.fieldNum}: ${h === '' ? '""' : '0x' + h} (${f.lenEnd - f.lenStart} bytes)`);
      }
    }
  }
  return lines;
}

// Public: protobuf_decode (schemaless).
export function protobufDecodeRaw(input) {
  const bytes = toBytes(input);
  if (bytes.length === 0) return '(empty message)';
  let fields;
  try {
    fields = parseMessage(bytes, 0, bytes.length, 0);
  } catch (e) {
    return `Error: not a valid protobuf wire-format message (${e.message})`;
  }
  const lines = renderFields(bytes, fields, 0, 0);
  return lines.join('\n');
}
