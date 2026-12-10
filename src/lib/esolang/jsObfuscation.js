// Static, no-eval decoders for JS obfuscation schemes. These NEVER execute the
// attacker-controlled JavaScript. They evaluate only the obfuscation's own
// value algebra symbolically, so they are safe to run on hostile input.
//
// JSFuck: a complete safe evaluator over the 6-character grammar []()!+ that
//   models JS primitive coercion (arrays, numbers, booleans, undefined, string
//   concatenation and indexing). It decodes the self-contained value subset
//   (numbers, the strings derived from false/true/undefined/NaN, concatenations
//   and character indexing). It REFUSES to evaluate function/constructor calls
//   (that is where code execution lives); when it meets one it stops and
//   reports the limitation together with whatever it safely recovered.
//
// aaencode / jjencode: detected and reported. Full source recovery requires
//   evaluating constructed functions, which is disabled for safety; any plainly
//   embedded string/escape literals are surfaced.

// ---------- JSFuck ----------
const SAFETY_STOP = Symbol('jsfuck-call');

function toStringVal(v) {
  switch (v.t) {
    case 'num': return String(v.v);              // NaN -> "NaN", Infinity -> "Infinity"
    case 'str': return v.v;
    case 'bool': return v.v ? 'true' : 'false';
    case 'undef': return 'undefined';
    case 'arr': return '';                        // [] -> ""
    case 'arrv': return toStringVal(v.v);         // [x] -> String(x)
    default: return '';
  }
}
function toNumberVal(v) {
  switch (v.t) {
    case 'num': return v.v;
    case 'bool': return v.v ? 1 : 0;
    case 'undef': return NaN;
    case 'arr': return 0;                          // +[] -> 0
    case 'arrv': return toNumberVal(v.v);          // +[x] -> ToNumber(x)
    case 'str': { const s = v.v.trim(); if (s === '') return 0; const n = Number(s); return n; }
    default: return NaN;
  }
}
function toBoolVal(v) {
  switch (v.t) {
    case 'num': return v.v !== 0 && !Number.isNaN(v.v);
    case 'str': return v.v.length > 0;
    case 'bool': return v.v;
    case 'undef': return false;
    case 'arr': case 'arrv': return true;          // any array object is truthy
    default: return false;
  }
}
// ToPrimitive (arrays -> their string form).
function toPrimitive(v) {
  if (v.t === 'arr') return { t: 'str', v: '' };
  if (v.t === 'arrv') return { t: 'str', v: toStringVal(v.v) };
  return v;
}
function addVal(a, b) {
  const pa = toPrimitive(a), pb = toPrimitive(b);
  if (pa.t === 'str' || pb.t === 'str') return { t: 'str', v: toStringVal(pa) + toStringVal(pb) };
  return { t: 'num', v: toNumberVal(pa) + toNumberVal(pb) };
}
function indexVal(a, idx) {
  const s = toStringVal(a);
  const i = toNumberVal(idx);
  if (!Number.isInteger(i) || i < 0 || i >= s.length) return { t: 'undef' };
  return { t: 'str', v: s[i] };
}

function evalJsfuck(src) {
  const code = String(src || '').replace(/\s+/g, '');
  let pos = 0;
  const peek = () => code[pos];

  function parseExpr() { return parseAdd(); }
  function parseAdd() {
    let left = parseUnary();
    while (peek() === '+') { pos++; left = addVal(left, parseUnary()); }
    return left;
  }
  function parseUnary() {
    if (peek() === '!') { pos++; return { t: 'bool', v: !toBoolVal(parseUnary()) }; }
    if (peek() === '+') { pos++; return { t: 'num', v: toNumberVal(parseUnary()) }; }
    return parsePostfix();
  }
  function parsePostfix() {
    let base = parsePrimary();
    for (;;) {
      if (peek() === '[') { pos++; const idx = parseExpr(); if (peek() !== ']') throw new Error('malformed index'); pos++; base = indexVal(base, idx); }
      else if (peek() === '(') {
        // A call = attempted code execution. Refuse; capture any string args.
        const args = [];
        pos++;
        if (peek() !== ')') { args.push(parseExpr()); while (peek() === '+' || peek() === ',') { pos++; args.push(parseExpr()); } }
        if (peek() === ')') pos++;
        const err = new Error('call'); err.stop = SAFETY_STOP; err.args = args.map(toStringVal); throw err;
      } else break;
    }
    return base;
  }
  function parsePrimary() {
    const c = peek();
    if (c === '(') { pos++; const e = parseExpr(); if (peek() !== ')') throw new Error('unbalanced'); pos++; return e; }
    if (c === '[') {
      pos++;
      if (peek() === ']') { pos++; return { t: 'arr' }; }
      const inner = parseExpr();
      if (peek() !== ']') throw new Error('unbalanced bracket');
      pos++;
      return { t: 'arrv', v: inner };
    }
    throw new Error(`unexpected '${c || 'EOF'}' at ${pos}`);
  }

  const result = parseExpr();
  if (pos < code.length) throw new Error(`trailing input at ${pos}`);
  return result;
}

export function jsfuckDecode(input) {
  const code = String(input || '');
  if (!code.trim()) return '';
  const stripped = code.replace(/\s+/g, '');
  if (!/^[\[\]()!+]+$/.test(stripped)) {
    throw new Error('Input is not JSFuck (only the characters [ ] ( ) ! + are allowed)');
  }
  try {
    const v = evalJsfuck(stripped);
    return toStringVal(v);
  } catch (e) {
    if (e.stop === SAFETY_STOP) {
      const captured = (e.args || []).filter(Boolean);
      const note = 'This JSFuck payload calls a constructed function (code execution), which static decoding does NOT evaluate for safety.';
      if (captured.length) return `${note}\nSafely recovered call argument(s):\n${captured.join('\n')}`;
      return `${note}\nNo argument string was recoverable from the safe value subset alone.`;
    }
    throw new Error(`JSFuck decode failed: ${e.message}`);
  }
}

// ---------- aaencode ----------
export function aaencodeDecode(input) {
  const code = String(input || '');
  const looksAa = /ﾟωﾟ|ﾟДﾟ|ﾟΘﾟ|ﾟｰﾟ|ﾟoﾟ|（|）/.test(code) && /ﾟ/.test(code);
  if (!looksAa) throw new Error('Input does not look like aaencode output');
  // The payload is assembled from constructed functions; evaluating it requires
  // running the obfuscated JS, which is disabled for safety. Surface any plainly
  // embedded string/escape literals.
  const literals = extractSafeLiterals(code);
  const note = 'aaencode detected. Full source recovery requires evaluating constructed functions, which static decoding does NOT perform for safety (do not eval attacker JS).';
  return literals.length
    ? `${note}\nSafely extracted literal(s):\n${literals.join('\n')}`
    : `${note}\nNo plainly embedded literals were present to extract.`;
}

// ---------- jjencode ----------
export function jjencodeDecode(input) {
  const code = String(input || '');
  // jjencode defines a global var set to an object, then builds the payload via
  // $.$_ style concatenations. Signature: a var assigned ($=~[]) then $.$...
  const looksJj = /(\$|[A-Za-z_$][\w$]*)\s*=\s*~\[\]/.test(code) || /\$\.\$[_$]?/.test(code);
  if (!looksJj) throw new Error('Input does not look like jjencode output');
  const literals = extractSafeLiterals(code);
  const note = 'jjencode detected. Full source recovery requires evaluating the constructed $ object, which static decoding does NOT perform for safety (do not eval attacker JS).';
  return literals.length
    ? `${note}\nSafely extracted literal(s):\n${literals.join('\n')}`
    : `${note}\nNo plainly embedded literals were present to extract.`;
}

// Pull out quoted string literals and \xNN / \uNNNN / \NNN escapes that sit in
// the source as-is (static, no evaluation).
function extractSafeLiterals(code) {
  const out = [];
  const strRe = /"((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'/g;
  let m;
  while ((m = strRe.exec(code)) !== null) {
    const raw = m[1] !== undefined ? m[1] : m[2];
    if (raw && raw.length) out.push(raw);
  }
  return [...new Set(out)];
}
