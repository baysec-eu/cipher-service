// PowerShell char-code obfuscation -> text. Counterpart of ps_char_array
// (src/lib/encoder/powershellCharArray.js). Decimal and 0x hex codes.
//
//   [char[]](72,101,108) -join ''      -> Hel   (also @(...), "" separator)
//   ([char[]](72,101)) -join ''        -> He
//   -join [char[]](72,101)             -> He    (also -join ([char[]](...)))
//   [string]::Join('', [char[]](...))  -> joined
//   [string]::new([char[]](72,105))    -> Hi
//   [string][char[]]@(72,101,108)      -> H e l (a cast joins with $OFS, a space)
//   [char]72+[char]101                 -> He    ([char](72), ([char]0x48), quoted
//                                                parts in the same + chain)
// Results match pwsh 7. Anything else is left unchanged.

const NUM = '(?:0[xX][0-9a-fA-F]+|\\d+)';
const LIST = `\\s*${NUM}(?:\\s*,\\s*${NUM})*\\s*`;
const CHARARR = `\\[(?:system\\.)?char\\[\\]\\]\\s*@?\\((${LIST})\\)`;
const EMPTY = `(?:''|"")`;
const JOIN = `-join\\s*${EMPTY}`;

const CHAR_T = `\\[(?:system\\.)?char\\]\\s*(?:\\(\\s*${NUM}\\s*\\)|${NUM})`;
const TERM = `(?:\\(\\s*${CHAR_T}\\s*\\)|${CHAR_T}|'(?:[^']|'')*'|"[^"\`$]*")`;
const CHAIN = new RegExp(`${TERM}(?:\\s*\\+\\s*${TERM})*`, 'gi');
const CHAR_ONE = new RegExp(`\\[(?:system\\.)?char\\]\\s*(?:\\(\\s*(${NUM})\\s*\\)|(${NUM}))`, 'i');

const code = (n) => {
  const v = /^0x/i.test(n) ? parseInt(n.slice(2), 16) : parseInt(n, 10);
  return Number.isInteger(v) && v >= 0 && v <= 0xffff ? v : null;
};

function listText(list, sep = '') {
  const codes = list.split(',').map((x) => code(x.trim()));
  if (codes.some((c) => c === null)) return null;
  return codes.map((c) => String.fromCharCode(c)).join(sep);
}

const RULES = [
  [new RegExp(`\\(\\s*${CHARARR}\\s*\\)\\s*${JOIN}`, 'gi'), (l) => listText(l)],
  [new RegExp(`${CHARARR}\\s*${JOIN}`, 'gi'), (l) => listText(l)],
  [new RegExp(`-join\\s*\\(\\s*${CHARARR}\\s*\\)`, 'gi'), (l) => listText(l)],
  [new RegExp(`-join\\s*${CHARARR}`, 'gi'), (l) => listText(l)],
  [new RegExp(`\\[string\\]::join\\(\\s*${EMPTY}\\s*,\\s*${CHARARR}\\s*\\)`, 'gi'), (l) => listText(l)],
  [new RegExp(`\\[string\\]::new\\(\\s*${CHARARR}\\s*\\)`, 'gi'), (l) => listText(l)],
  [new RegExp(`\\[string\\]\\s*${CHARARR}`, 'gi'), (l) => listText(l, ' ')],
];

const TERM_Y = new RegExp(`(?:\\s*\\+\\s*)?(${TERM})`, 'iy');

function chainText(chain) {
  const terms = [];
  TERM_Y.lastIndex = 0;
  let m;
  while (TERM_Y.lastIndex < chain.length && (m = TERM_Y.exec(chain))) terms.push(m[1]);
  let any = false;
  let out = '';
  for (const t of terms) {
    const m = CHAR_ONE.exec(t);
    if (m) {
      const c = code(m[1] || m[2]);
      if (c === null) return null;
      out += String.fromCharCode(c);
      any = true;
    } else if (t[0] === "'") out += t.slice(1, -1).replace(/''/g, "'");
    else if (t[0] === '"') out += t.slice(1, -1);
    else return null;
  }
  return any ? out : null;
}

export function decodePowershellCharArray(input) {
  let s = input == null ? '' : String(input);
  for (const [re, fn] of RULES) s = s.replace(re, (m, list) => { const r = fn(list); return r === null ? m : r; });
  return s.replace(CHAIN, (m) => { const r = chainText(m); return r === null ? m : r; });
}
