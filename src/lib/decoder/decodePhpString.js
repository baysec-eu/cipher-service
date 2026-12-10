// Decode an obfuscated PHP string expression built from chr(), "\xHH" and
// pack("C*",..) tokens, optionally concatenated with . (the PHP concatenation
// operator). Tokens are parsed structurally so the concatenation operators
// BETWEEN tokens are consumed, while a literal '.' that was itself encoded is
// recovered from its token. Inverse of the php_chr_hex / php_pack encoders.
export function decodePhpString(s) {
  if (!s) return s;

  const tokenRe = /chr\((\d+)\)|"\\x([0-9A-Fa-f]{2})"|pack\("C\*",([0-9,\s]+)\)/gi;
  let out = '';
  let last = 0;
  let matched = false;
  let m;
  while ((m = tokenRe.exec(s)) !== null) {
    matched = true;
    const between = s.slice(last, m.index);
    // Drop pure concatenation glue (whitespace and the '.' operator); keep real text.
    if (between && !/^[\s.]*$/.test(between)) out += between;
    if (m[1] !== undefined) out += String.fromCharCode(parseInt(m[1], 10));
    else if (m[2] !== undefined) out += String.fromCharCode(parseInt(m[2], 16));
    else if (m[3] !== undefined) {
      out += m[3].split(',').map(code => String.fromCharCode(parseInt(code.trim(), 10))).join('');
    }
    last = tokenRe.lastIndex;
  }

  if (!matched) return s; // nothing recognisable to decode

  const tail = s.slice(last);
  if (tail && !/^[\s.]*$/.test(tail)) out += tail;
  return out;
}
