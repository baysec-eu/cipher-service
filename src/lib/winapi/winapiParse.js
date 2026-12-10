// Shared, deterministic parsing of WinAPI signature strings. Used by the pack
// builder (scripts/build-winapi-pack.mjs) and by the loader (winapiData.js), so
// the packs only store the original raw text and every derived field is
// recomputed identically on both sides.

// Calling-convention tokens that the source sometimes glues onto the return type.
const CALLCONV = new Set(['NTAPI', 'WINAPI', 'WINAPIV', 'APIENTRY', 'CALLBACK', 'STDCALL', 'STDAPI', 'STDMETHODCALLTYPE',
  'FASTCALL', 'NTSYSAPI', 'NTSYSCALLAPI', '__stdcall', '__cdecl', '__fastcall', '__vectorcall', '_stdcall', '_cdecl', 'CDECL', 'PASCAL']);
// Function attributes that are neither a type nor a calling convention.
const ATTRS = new Set(['DECLSPEC_NORETURN', 'DECLSPEC_NOINLINE', 'FORCEINLINE', 'NTKERNELAPI', 'NTHALAPI', 'DECLSPEC_IMPORT']);
// Old-style annotation macros.
const MACRO_ANN = new Set(['IN', 'OUT', 'OPTIONAL', 'IN_OUT', '__in', '__out', '__inout', '__in_opt', '__out_opt', '__inout_opt', '__reserved', '__inner_callback', '__drv_aliasesMem']);
// C keywords that can end a type, so a last token like this is never a parameter name.
const TYPE_WORDS = new Set(['int', 'long', 'char', 'short', 'void', 'double', 'float', 'unsigned', 'signed', 'const', 'volatile', 'struct', 'union', 'enum', 'VOID', 'CONST']);

/**
 * Normalise a raw return-type string.
 * Whitespace (including newlines) collapses to single spaces; calling-convention
 * tokens move to `callconv`, attribute tokens to `attributes`.
 * @returns {{ ret: string, callconv: string, attributes: string[] }}
 */
export function parseRet(raw) {
  const toks = String(raw || '').split(/\s+/).filter(Boolean);
  const keep = [], cc = [], attrs = [];
  for (const t of toks) {
    if (CALLCONV.has(t)) cc.push(t);
    else if (ATTRS.has(t)) attrs.push(t);
    else keep.push(t);
  }
  return { ret: keep.join(' ').replace(/\s+\*/g, ' *'), callconv: cc.join(' '), attributes: attrs };
}

/** Parenthesis depth balance of a string (0 = balanced). */
export function parenBalance(s) {
  let d = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 40) d++;
    else if (c === 41) d--;
  }
  return d;
}

function isSalToken(tok) {
  return /^_[A-Z][A-Za-z0-9_]*_$/.test(tok) || /^__drv_[A-Za-z0-9_]+$/.test(tok) || MACRO_ANN.has(tok);
}

/**
 * Split a raw parameter string into annotations, type and name.
 * The raw text is never altered; `type` is the C type with SAL / IN / OUT
 * annotations removed and whitespace collapsed; `name` is the parameter name
 * or '' when the source only gives a type. A parameter whose parentheses do not
 * balance (cut in the source) yields type '' and name '' and `broken: true`.
 * @returns {{ raw: string, type: string, name: string, annotations: string[], broken: boolean }}
 */
export function parseParam(raw) {
  const s = String(raw);
  if (parenBalance(s) !== 0) return { raw: s, type: '', name: '', annotations: [], broken: true };
  // Tokenise, keeping annotation calls like _Out_writes_bytes_(a, b) as one token.
  const toks = [];
  let i = 0;
  const n = s.length;
  while (i < n) {
    while (i < n && /\s/.test(s[i])) i++;
    if (i >= n) break;
    let j = i;
    while (j < n && !/[\s(]/.test(s[j])) j++;
    let tok = s.slice(i, j);
    if (j < n && s[j] === '(' && (isSalToken(tok) || /^_[A-Z][A-Za-z0-9_]*_$/.test(tok) || /^__drv_/.test(tok))) {
      let d = 0, k = j;
      for (; k < n; k++) {
        if (s[k] === '(') d++;
        else if (s[k] === ')') { d--; if (d === 0) { k++; break; } }
      }
      toks.push({ t: s.slice(i, k), ann: true });
      i = k;
      continue;
    }
    if (j < n && s[j] === '(') {
      // Not an annotation (e.g. a function-pointer fragment): take up to the matching ')'.
      let d = 0, k = j;
      for (; k < n; k++) {
        if (s[k] === '(') d++;
        else if (s[k] === ')') { d--; if (d === 0) { k++; break; } }
      }
      tok = s.slice(i, k);
      j = k;
    }
    toks.push({ t: tok, ann: isSalToken(tok) });
    i = j;
  }
  const annotations = toks.filter(x => x.ann).map(x => x.t);
  const rest = toks.filter(x => !x.ann).map(x => x.t);
  if (rest.length === 0) return { raw: s, type: '', name: '', annotations, broken: false };
  // Separate leading/trailing '*' glued to the name: "DWORD *pdwResult".
  let name = '';
  let typeToks = rest.slice();
  if (rest.length >= 2) {
    let last = rest[rest.length - 1];
    let stars = '';
    const m0 = /^(\**)(.*)$/.exec(last);
    stars = m0[1];
    last = m0[2];
    let arr = '';
    const ma = /^([A-Za-z_][A-Za-z0-9_]*)((?:\[[^\]]*\])+)$/.exec(last);
    if (ma) { last = ma[1]; arr = ma[2]; }
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(last) && !TYPE_WORDS.has(last)) {
      name = last;
      typeToks = rest.slice(0, -1);
      if (stars) typeToks.push(stars);
      if (arr) typeToks.push(arr);
    }
  }
  let type = typeToks.join(' ').replace(/\s+\*/g, ' *').replace(/\s+\[/g, '[');
  // "DWORD *" style: attach the star with a single space before it.
  type = type.replace(/([^\s*])\*/g, '$1 *');
  return { raw: s, type, name, annotations, broken: false };
}

/** Source and documented flag inferred from the function link. */
export function linkSource(link) {
  const l = String(link || '');
  if (l.includes('/microsoft/windows-rs/') || l.includes('win32metadata')) return 'win32metadata';
  if (l.includes('/reactos/')) return 'reactos';
  if (l.includes('/phnt/')) return 'phnt';
  return 'unknown';
}

/** True when any parameter of the list has unbalanced parentheses (list cut short in the source). */
export function isTruncated(params) {
  for (const p of params) if (parenBalance(String(p)) !== 0) return true;
  return false;
}
