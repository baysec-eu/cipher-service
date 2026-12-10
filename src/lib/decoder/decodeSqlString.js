import { decodeHex } from './decodeHex.js';

// Decode an obfuscated SQL string expression built from CHAR(), 0xHEX and
// UNHEX('..') tokens, optionally concatenated with + (MSSQL) or || (ANSI).
// The tokens are parsed structurally so the concatenation operators BETWEEN
// tokens are consumed, while a literal operator that was itself encoded (e.g.
// a '+' encoded as 0x2b) is recovered from its token. Inverse of the
// sql_char_hex / sql_unhex / sql_hex_literal encoders.
export function decodeSqlString(s) {
  if (!s) return s;

  const tokenRe = /UNHEX\('([0-9A-Fa-f]+)'\)|CHAR\((\d+)\)|0x([0-9A-Fa-f]+)/gi;
  let out = '';
  let last = 0;
  let matched = false;
  let m;
  while ((m = tokenRe.exec(s)) !== null) {
    matched = true;
    const between = s.slice(last, m.index);
    // Drop pure concatenation glue (whitespace, +, ||); keep any real text.
    if (between && !/^[\s+|]*$/.test(between)) out += between;
    if (m[1] !== undefined) out += decodeHex(m[1]);
    else if (m[2] !== undefined) out += String.fromCharCode(parseInt(m[2], 10));
    else if (m[3] !== undefined) out += decodeHex(m[3]);
    last = tokenRe.lastIndex;
  }

  if (!matched) return s; // nothing recognisable to decode

  const tail = s.slice(last);
  if (tail && !/^[\s+|]*$/.test(tail)) out += tail;
  return out;
}
