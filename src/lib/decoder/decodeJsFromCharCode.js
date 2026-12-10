// JS String.fromCharCode Decode: turns String.fromCharCode(72,101,...) back
// into text. Several calls joined with + are concatenated. Arguments may be
// decimal, 0x hex, 0o octal, 0b binary or legacy leading-0 octal literals
// (JS semantics: "010" is 8, "089" is decimal 89). Codes are taken modulo
// 2^16 like String.fromCharCode itself.
// Input made only of calls (and +) gives just the decoded text; otherwise each
// call chain is replaced in place by the decoded text.

const CALL = /String\s*\.\s*fromCharCode\s*\(([^()]*)\)/g;
const CHAIN = /String\s*\.\s*fromCharCode\s*\([^()]*\)(?:\s*\+\s*String\s*\.\s*fromCharCode\s*\([^()]*\))*/g;

function parseLiteral(tok) {
  const t = tok.trim().replace(/_/g, '');
  let n;
  if (/^0[xX][0-9a-fA-F]+$/.test(t)) n = parseInt(t.slice(2), 16);
  else if (/^0[oO][0-7]+$/.test(t)) n = parseInt(t.slice(2), 8);
  else if (/^0[bB][01]+$/.test(t)) n = parseInt(t.slice(2), 2);
  else if (/^0[0-7]+$/.test(t)) n = parseInt(t, 8); // legacy octal
  else if (/^\d+$/.test(t)) n = parseInt(t, 10);
  else throw new Error(`Not a number literal in String.fromCharCode: "${tok.trim().slice(0, 20)}"`);
  return n & 0xffff;
}

function decodeArgs(args) {
  const parts = args.split(',');
  if (parts.length && parts[parts.length - 1].trim() === '') parts.pop(); // trailing comma
  return parts.map((p) => String.fromCharCode(parseLiteral(p))).join('');
}

function decodeChain(chain) {
  let out = '';
  for (const m of chain.matchAll(CALL)) out += decodeArgs(m[1]);
  return out;
}

export function decodeJsFromCharCode(input) {
  const s = String(input ?? '');
  if (!s.trim()) return '';
  if (!/String\s*\.\s*fromCharCode\s*\(/.test(s)) throw new Error('No String.fromCharCode(...) call found');
  const only = s.trim().replace(/;$/, '');
  const chains = only.match(CHAIN) || [];
  if (chains.length && only.replace(CHAIN, '').replace(/[\s+]/g, '') === '') return chains.map(decodeChain).join('');
  return s.replace(CHAIN, (c) => decodeChain(c));
}
