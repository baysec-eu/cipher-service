/**
 * Symbol demangling (pure JS): Itanium C++ ABI and Rust (legacy and v0).
 *
 * demangle(name) returns the demangled string, or null when the name is not
 * mangled or uses a construct this implementation does not support. A failed
 * parse never produces a partial / guessed result: the caller keeps the raw
 * name. Output formatting follows the common LLVM-style demangler output.
 *
 * Accepts names with the extra leading underscore used by Mach-O (__Z..., __R...).
 */

class Fail extends Error {}
const fail = () => { throw new Fail(); };

// ---------------------------------------------------------------------------
// Itanium C++ ABI
// ---------------------------------------------------------------------------
const BUILTIN = {
  v: 'void', w: 'wchar_t', b: 'bool', c: 'char', a: 'signed char', h: 'unsigned char', s: 'short', t: 'unsigned short', i: 'int',
  j: 'unsigned int', l: 'long', m: 'unsigned long', x: 'long long', y: 'unsigned long long', n: '__int128', o: 'unsigned __int128',
  f: 'float', d: 'double', e: 'long double', g: '__float128', z: '...'
};
const BUILTIN_D = { d: 'decimal64', e: 'decimal128', f: 'decimal32', h: 'half', i: 'char32_t', s: 'char16_t', u: 'char8_t', a: 'auto', c: 'decltype(auto)', n: 'std::nullptr_t' };
const OPS = {
  nw: 'new', na: 'new[]', dl: 'delete', da: 'delete[]', aw: 'co_await', ps: '+', ng: '-', ad: '&', de: '*', co: '~', pl: '+', mi: '-', ml: '*', dv: '/', rm: '%',
  an: '&', or: '|', eo: '^', aS: '=', pL: '+=', mI: '-=', mL: '*=', dV: '/=', rM: '%=', aN: '&=', oR: '|=', eO: '^=', ls: '<<', rs: '>>',
  lS: '<<=', rS: '>>=', eq: '==', ne: '!=', lt: '<', gt: '>', le: '<=', ge: '>=', ss: '<=>', nt: '!', aa: '&&', oo: '||', pp: '++', mm: '--',
  cm: ',', pm: '->*', pt: '->', cl: '()', ix: '[]', qu: '?'
};
const STD_SUBS = {
  a: { short: 'std::allocator', full: 'std::allocator', base: 'allocator' },
  b: { short: 'std::basic_string', full: 'std::basic_string', base: 'basic_string' },
  s: { short: 'std::string', full: 'std::basic_string<char, std::char_traits<char>, std::allocator<char> >', base: 'basic_string' },
  i: { short: 'std::istream', full: 'std::basic_istream<char, std::char_traits<char> >', base: 'basic_istream' },
  o: { short: 'std::ostream', full: 'std::basic_ostream<char, std::char_traits<char> >', base: 'basic_ostream' },
  d: { short: 'std::iostream', full: 'std::basic_iostream<char, std::char_traits<char> >', base: 'basic_iostream' }
};
// binary operator precedence (lower binds tighter), as used for parenthesisation
const BINOPS = { pm: 4, ml: 5, dv: 5, rm: 5, pl: 6, mi: 6, ls: 7, rs: 7, ss: 8, lt: 9, gt: 9, le: 9, ge: 9, eq: 10, ne: 10, an: 11, eo: 12, or: 13,
  aa: 14, oo: 15, aS: 17, pL: 17, mI: 17, mL: 17, dV: 17, rM: 17, aN: 17, oR: 17, eO: 17, lS: 17, rS: 17, cm: 18 };
const UNOPS = { nt: '!', ng: '-', ps: '+', ad: '&', de: '*', co: '~' };
const LIT_SUFFIX = { i: '', j: 'u', l: 'l', m: 'ul', x: 'll', y: 'ull' };

const N = (s) => ({ k: 'name', s });

class Itanium {
  constructor(s) { this.s = s; this.p = 0; this.subs = []; this.tmplStack = []; this.pendingT = []; }
  peek(o = 0) { return this.s[this.p + o] || ''; }
  eat(c) { if (this.s.startsWith(c, this.p)) { this.p += c.length; return true; } return false; }
  need(c) { if (!this.eat(c)) fail(); }
  number() {
    const neg = this.eat('n'); const st = this.p;
    while (/[0-9]/.test(this.peek())) this.p++;
    if (st === this.p) fail();
    return (neg ? '-' : '') + this.s.slice(st, this.p);
  }
  seqId() {
    if (this.eat('_')) return 0;
    let v = 0; const st = this.p;
    while (/[0-9A-Z]/.test(this.peek())) { const c = this.peek(); v = v * 36 + (c <= '9' ? c.charCodeAt(0) - 48 : c.charCodeAt(0) - 55); this.p++; }
    if (st === this.p) fail();
    this.need('_');
    return v + 1;
  }

  mangled() {
    this.need('_Z');
    const enc = this.encoding(true);
    let suffix = '';
    if (this.p < this.s.length) {
      if (this.peek() === '.') { suffix = ' (' + this.s.slice(this.p) + ')'; this.p = this.s.length; }
      else fail();
    }
    return this.print(enc) + suffix;
  }

  encoding(top) {
    const c = this.peek();
    if (c === 'T' || (c === 'G' && /[VRTA]/.test(this.peek(1)))) return this.specialName();
    const saveT = this.pendingT; this.pendingT = [];
    const nameInfo = this.name();
    let result;
    if (this.p >= this.s.length || this.peek() === 'E' || this.peek() === '.' || (!top && this.peek() === '_')) {
      result = nameInfo.node;
    } else {
      // function: return type present for template functions except ctor/dtor/conversion
      let ret = null;
      if (nameInfo.template && !nameInfo.ctorDtorConv) ret = this.type();
      const params = this.bareFunctionType();
      result = { k: 'fn', name: nameInfo.node, ret, params, cv: nameInfo.cv, ref: nameInfo.ref };
    }
    const env = nameInfo.template ? nameInfo.targs : null;
    for (const t of this.pendingT) if (!t.env) t.env = env;
    this.pendingT = saveT;
    return result;
  }

  bareFunctionType() {
    const params = [];
    while (this.p < this.s.length && this.peek() !== 'E' && this.peek() !== '.') params.push(this.type());
    if (!params.length) fail();
    if (params.length === 1 && params[0].k === 'name' && params[0].s === 'void') return [];
    return params;
  }

  callOffset() {
    if (this.eat('h')) { this.number(); this.need('_'); return; }
    if (this.eat('v')) { this.number(); this.need('_'); this.number(); this.need('_'); return; }
    fail();
  }

  specialName() {
    if (this.eat('TV')) return { k: 'special', pre: 'vtable for ', inner: this.type() };
    if (this.eat('TT')) return { k: 'special', pre: 'VTT for ', inner: this.type() };
    if (this.eat('TI')) return { k: 'special', pre: 'typeinfo for ', inner: this.type() };
    if (this.eat('TS')) return { k: 'special', pre: 'typeinfo name for ', inner: this.type() };
    if (this.eat('Th')) { this.number(); this.need('_'); return { k: 'special', pre: 'non-virtual thunk to ', inner: this.encoding(false) }; }
    if (this.eat('Tv')) { this.number(); this.need('_'); this.number(); this.need('_'); return { k: 'special', pre: 'virtual thunk to ', inner: this.encoding(false) }; }
    if (this.eat('Tc')) { this.callOffset(); this.callOffset(); return { k: 'special', pre: 'covariant return thunk to ', inner: this.encoding(false) }; }
    if (this.eat('TW')) return { k: 'special', pre: 'thread-local wrapper routine for ', inner: this.name().node };
    if (this.eat('TH')) return { k: 'special', pre: 'thread-local initialization routine for ', inner: this.name().node };
    if (this.eat('TC')) {
      const a = this.type(); this.number(); this.need('_'); const b = this.type();
      return { k: 'special2', pre: 'construction vtable for ', a: b, mid: '-in-', b: a };
    }
    if (this.eat('GV')) return { k: 'special', pre: 'guard variable for ', inner: this.name().node };
    if (this.eat('GR')) {
      const n = this.name().node;
      if (!this.eat('_') && this.p < this.s.length) this.seqId();
      return { k: 'special', pre: 'reference temporary for ', inner: n };
    }
    if (this.eat('GTt')) return { k: 'special', pre: 'transaction clone for ', inner: this.encoding(false) };
    if (this.eat('GA')) return { k: 'special', pre: 'hidden alias for ', inner: this.encoding(false) };
    fail();
  }

  // returns { node, template, targs, ctorDtorConv, cv, ref }
  name() {
    const c = this.peek();
    if (c === 'N') return this.nestedName();
    if (c === 'Z') return this.localName();
    // unscoped-name / unscoped-template-name / substitution
    let node, isSub = false;
    if (c === 'S' && this.peek(1) !== 't') {
      node = this.substitution(); isSub = true;
      if (this.peek() !== 'I') fail();
    } else {
      const std = this.eat('St');
      const u = this.unqualifiedName(null);
      node = std ? { k: 'nested', parts: [N('std'), u.node] } : u.node;
      if (u.ctorDtorConv) fail();
    }
    if (this.peek() === 'I') {
      if (!isSub) this.subs.push(node);
      const targs = this.templateArgs();
      const t = { k: 'tmpl', name: node, args: targs };
      return { node: t, template: true, targs, ctorDtorConv: false };
    }
    return { node, template: false };
  }

  localName() {
    this.need('Z');
    const enc = this.encoding(false);
    this.need('E');
    if (this.eat('s')) { this.discriminator(); return { node: { k: 'local', enc, entity: N('string literal') }, template: false }; }
    if (this.eat('d')) { if (this.peek() !== '_') this.number(); this.need('_'); }
    const inner = this.name();
    this.discriminator();
    return { node: { k: 'local', enc, entity: inner.node }, template: inner.template, targs: inner.targs, ctorDtorConv: inner.ctorDtorConv, cv: inner.cv, ref: inner.ref };
  }

  discriminator() {
    if (this.peek() !== '_') return;
    if (this.eat('__')) { this.number(); this.need('_'); return; }
    this.p++;
    if (/[0-9]/.test(this.peek())) this.p++; else fail();
  }

  cvQuals() {
    const q = [];
    if (this.eat('r')) q.push('restrict');
    if (this.eat('V')) q.push('volatile');
    if (this.eat('K')) q.push('const');
    return q;
  }

  nestedName() {
    this.need('N');
    const cvq = this.cvQuals();
    const cv = cvq.length ? ' ' + cvq.slice().reverse().join(' ') : '';
    let ref = '';
    if (this.eat('R')) ref = ' &'; else if (this.eat('O')) ref = ' &&';
    let cur = null; const parts = [];
    let lastTemplate = false, targs = null, cdc = false, lastBase = null;
    const mk = () => parts.length === 1 ? parts[0] : { k: 'nested', parts: parts.slice() };
    while (!this.eat('E')) {
      if (this.p >= this.s.length) fail();
      const c = this.peek();
      if (c === 'I') {
        if (!parts.length) fail();
        targs = this.templateArgs();
        const last = parts.pop();
        parts.push({ k: 'tmpl', name: last, args: targs });
        lastTemplate = true;
        if (this.peek() !== 'E') this.subs.push(mk());
        else cur = mk();
        continue;
      }
      lastTemplate = false; cdc = false;
      if (c === 'S' && this.peek(1) !== 't' && !parts.length) {
        const sub = this.substitution();
        parts.push(sub);
        lastBase = sub.stdBase || baseName(sub);
        continue;
      }
      if (c === 'S' && this.peek(1) === 't' && !parts.length) { this.p += 2; parts.push(N('std')); continue; }
      if (c === 'T' && !parts.length) { const t = this.templateParam(); parts.push(t); this.subs.push(mk()); continue; }
      if (c === 'D' && (this.peek(1) === 't' || this.peek(1) === 'T') && !parts.length) fail();
      if (c === 'M') { this.p++; continue; } // data member initializer prefix
      const u = this.unqualifiedName(lastBase);
      cdc = u.ctorDtorConv;
      if (parts.length === 1 && parts[0].k === 'name' && parts[0].s === 'std' && parts[0].std) parts.pop();
      parts.push(u.node);
      lastBase = u.base;
      if (this.peek() !== 'E') this.subs.push(mk());
    }
    if (!parts.length) fail();
    const node = cur || mk();
    return { node, template: lastTemplate, targs: lastTemplate ? targs : null, ctorDtorConv: cdc, cv, ref };
  }

  unqualifiedName(prevBase) {
    const c = this.peek();
    if (/[0-9]/.test(c)) {
      const s = this.sourceName();
      const node = this.abiTags(N(s));
      return { node, base: s };
    }
    if (c === 'C' && /[1-5I]/.test(this.peek(1))) {
      this.p++;
      if (this.eat('I')) { this.p++; this.type(); } else this.p++;
      if (prevBase == null) fail();
      return { node: this.abiTags(N(prevBase)), base: prevBase, ctorDtorConv: true };
    }
    if (c === 'D' && /[0-5]/.test(this.peek(1))) {
      this.p += 2;
      if (prevBase == null) fail();
      return { node: this.abiTags(N('~' + prevBase)), base: prevBase, ctorDtorConv: true };
    }
    if (c === 'U') {
      if (this.eat('Ut')) { let n = ''; if (this.peek() !== '_') n = this.number(); this.need('_'); return { node: N("'unnamed" + n + "'"), base: '' }; }
      if (this.eat('Ul')) {
        const params = [];
        const saveL = this.inLambdaSig; this.inLambdaSig = true;
        while (!this.eat('E')) { if (this.p >= this.s.length) fail(); params.push(this.type()); }
        this.inLambdaSig = saveL;
        let n = ''; if (this.peek() !== '_') n = this.number(); this.need('_');
        const pl = params.length === 1 && params[0].k === 'name' && params[0].s === 'void' ? [] : params;
        return { node: { k: 'lambda', n, params: pl }, base: '' };
      }
      fail();
    }
    if (c === 'D' && this.peek(1) === 'C') {
      this.p += 2; const names = [];
      while (!this.eat('E')) names.push(this.sourceName());
      return { node: N('[' + names.join(', ') + ']'), base: null };
    }
    if (c === 'L') { this.p++; return this.unqualifiedName(prevBase); }
    // operator
    const two = this.s.substr(this.p, 2);
    if (two === 'cv') {
      this.p += 2;
      const t = this.type();
      return { node: { k: 'conv', t }, base: null, ctorDtorConv: true };
    }
    if (two === 'li') { this.p += 2; const s = this.sourceName(); return { node: N('operator"" ' + s), base: null }; }
    if (c === 'v' && /[0-9]/.test(this.peek(1))) { this.p += 2; const s = this.sourceName(); return { node: N('operator ' + s), base: null }; }
    if (OPS[two]) {
      this.p += 2;
      const sym = OPS[two];
      const nm = /^[a-z]/.test(sym) ? 'operator ' + sym : 'operator' + sym;
      return { node: this.abiTags(N(nm)), base: null };
    }
    fail();
  }

  abiTags(node) {
    let n = node;
    while (this.peek() === 'B') { this.p++; const t = this.sourceName(); n = { k: 'abi', inner: n, tag: t }; }
    return n;
  }

  sourceName() {
    const st = this.p;
    while (/[0-9]/.test(this.peek())) this.p++;
    if (st === this.p) fail();
    const len = Number(this.s.slice(st, this.p));
    if (!len || this.p + len > this.s.length) fail();
    const id = this.s.substr(this.p, len); this.p += len;
    if (id.startsWith('_GLOBAL_') && /^_GLOBAL_[._$]N/.test(id)) return '(anonymous namespace)';
    return id;
  }

  substitution() {
    this.need('S');
    const c = this.peek();
    if (STD_SUBS[c]) { this.p++; const d = STD_SUBS[c]; return { k: 'name', s: d.short, stdFull: d.full, stdBase: d.base }; }
    const id = this.seqId();
    if (id >= this.subs.length) fail();
    return this.subs[id];
  }

  templateParam() {
    this.need('T');
    if (this.inLambdaSig) { if (!this.eat('_')) { this.number(); this.need('_'); } return N('auto'); }
    let idx = 0;
    if (this.eat('_')) idx = 0; else { idx = Number(this.number()) + 1; this.need('_'); }
    const node = { k: 'tparam', idx, env: null };
    this.pendingT.push(node);
    return node;
  }

  templateArgs() {
    this.need('I');
    const args = [];
    while (!this.eat('E')) {
      if (this.p >= this.s.length) fail();
      args.push(this.templateArg());
    }
    return args;
  }

  templateArg() {
    const c = this.peek();
    if (c === 'L') return this.exprPrimary();
    if (c === 'J') { this.p++; const els = []; while (!this.eat('E')) { if (this.p >= this.s.length) fail(); els.push(this.templateArg()); } return { k: 'pack', els }; }
    if (c === 'X') { this.p++; const e = this.expression(); this.need('E'); return e; }
    return this.type();
  }

  // Subset of <expression>: template / function parameters, literals,
  // unresolved names, calls, braced init, sizeof..., pack expansion, decltype.
  expression() {
    const c = this.peek(), two = this.s.substr(this.p, 2);
    if (c === 'T') return this.templateParam();
    if (c === 'L') return this.exprPrimary();
    if (two === 'fp') {
      this.p += 2; this.cvQuals(); let n = ''; if (this.peek() !== '_') n = this.number(); this.need('_');
      return N('fp' + n);
    }
    if (two === 'fL') {
      this.p += 2; this.number(); this.need('p'); this.cvQuals(); let n = ''; if (this.peek() !== '_') n = this.number(); this.need('_');
      return N('fp' + n);
    }
    if (two === 'cl') {
      this.p += 2; const callee = this.expression(); const args = [];
      while (!this.eat('E')) { if (this.p >= this.s.length) fail(); args.push(this.expression()); }
      return { k: 'cat', items: [callee, '(', { list: args }, ')'], prec: 1 };
    }
    if (two === 'tl') {
      this.p += 2; const t = this.type(); const args = [];
      while (!this.eat('E')) { if (this.p >= this.s.length) fail(); args.push(this.expression()); }
      return { k: 'cat', items: [t, '{', { list: args }, '}'] };
    }
    if (two === 'sZ') {
      this.p += 2; const e = this.peek() === 'T' ? this.templateParam() : this.expression();
      return { k: 'cat', items: ['sizeof...(', { k: 'packexp', inner: e }, ')'] };
    }
    if (BINOPS[two] !== undefined) { this.p += 2; const l = this.expression(); const r = this.expression(); return { k: 'bin', op: OPS[two], l, r, prec: BINOPS[two] }; }
    if (UNOPS[two]) { this.p += 2; return { k: 'un', op: UNOPS[two], e: this.expression(), prec: 2 }; }
    if (two === 'dt' || two === 'pt') { this.p += 2; const l = this.expression(); const r = this.expression(); return { k: 'mem', l, r, op: two === 'dt' ? '.' : '->', prec: 1 }; }
    if (/[0-9]/.test(c)) return this.simpleId();
    if (two === 'on') { this.p += 2; const t2 = this.s.substr(this.p, 2); if (!OPS[t2]) fail(); this.p += 2; const n = N('operator' + OPS[t2]); return this.peek() === 'I' ? { k: 'tmpl', name: n, args: this.templateArgs() } : n; }
    if (two === 'dn') { this.p += 2; return N('~' + this.sourceName()); }
    if (two === 'sp') { this.p += 2; return { k: 'packexp', inner: this.expression() }; }
    if (two === 'sr' || two === 'gs') return this.unresolvedName();
    if (two === 'st') { this.p += 2; return { k: 'cat', items: ['sizeof (', this.type(), ')'], prec: 2 }; }
    if (two === 'at') { this.p += 2; return { k: 'cat', items: ['alignof (', this.type(), ')'], prec: 2 }; }
    if (two === 'sz') { this.p += 2; return { k: 'cat', items: ['sizeof (', this.expression(), ')'], prec: 2 }; }
    if (two === 'nx') { this.p += 2; return { k: 'cat', items: ['noexcept (', this.expression(), ')'] }; }
    fail();
  }

  simpleId() {
    const s = this.sourceName();
    if (this.peek() === 'I') return { k: 'tmpl', name: N(s), args: this.templateArgs() };
    return N(s);
  }

  unresolvedName() {
    const parts = [];
    let global = false;
    if (this.eat('gs')) global = true;
    this.need('sr');
    if (this.eat('N')) {
      parts.push(this.type());
      while (!this.eat('E')) { if (this.p >= this.s.length) fail(); parts.push(this.simpleId()); }
    } else if (/[0-9]/.test(this.peek())) {
      while (!this.eat('E')) { if (this.p >= this.s.length) fail(); parts.push(this.simpleId()); }
    } else {
      parts.push(this.type());
    }
    if (this.eat('on')) { const two = this.s.substr(this.p, 2); if (!OPS[two]) fail(); this.p += 2; parts.push(N('operator' + OPS[two])); }
    else if (this.eat('dn')) { parts.push(N('~' + this.sourceName())); }
    else parts.push(this.simpleId());
    return { k: 'cat', items: [global ? '::' : '', { list: parts, sep: '::' }] };
  }

  exprPrimary() {
    this.need('L');
    if (this.eat('_Z')) { const e = this.encoding(false); this.need('E'); return e; }
    if (this.peek() === 'Z') fail();
    const t = this.type();
    const st = this.p;
    while (this.p < this.s.length && this.peek() !== 'E') this.p++;
    const raw = this.s.slice(st, this.p);
    this.need('E');
    if (t.k === 'name') {
      const tn = t.s;
      if (tn === 'bool' && (raw === '0' || raw === '1')) return N(raw === '1' ? 'true' : 'false');
      const code = Object.keys(BUILTIN).find(k => BUILTIN[k] === tn);
      if (code && LIT_SUFFIX[code] !== undefined && /^n?[0-9]+$/.test(raw)) return N(raw.replace(/^n/, '-') + LIT_SUFFIX[code]);
      if (/^n?[0-9]+$/.test(raw)) return N('(' + tn + ')' + raw.replace(/^n/, '-'));
    }
    if (/^n?[0-9]+$/.test(raw)) return { k: 'castlit', t, v: raw.replace(/^n/, '-') };
    fail();
  }

  type() {
    const c = this.peek();
    if (BUILTIN[c]) { this.p++; return N(BUILTIN[c]); }
    if (c === 'u') { this.p++; const s = this.sourceName(); const n = N(s); this.subs.push(n); return n; }
    if (c === 'D') {
      const d = this.peek(1);
      if (BUILTIN_D[d]) { this.p += 2; return N(BUILTIN_D[d]); }
      if (d === 'F') { this.p += 2; const n = this.number(); this.need('_'); return N('_Float' + n); }
      if (d === 'p') { this.p += 2; const t = this.type(); const n = { k: 'expand', inner: t }; this.subs.push(n); return n; }
      if (d === 'x' || d === 'o' || d === 'O' || d === 'w') return this.functionType([]);
      if (d === 't' || d === 'T') { this.p += 2; const e = this.expression(); this.need('E'); const n = { k: 'cat', items: ['decltype(', e, ')'] }; this.subs.push(n); return n; }
      fail();
    }
    if (c === 'r' || c === 'V' || c === 'K') {
      const q = this.cvQuals();
      if (this.peek() === 'F' || (this.peek() === 'D' && /[xoOw]/.test(this.peek(1)))) {
        const f = this.functionType(q);
        return f;
      }
      const inner = this.type();
      const n = { k: 'qual', inner, q };
      this.subs.push(n);
      return n;
    }
    if (c === 'F') { const f = this.functionType([]); return f; }
    if (c === 'P' || c === 'R' || c === 'O') {
      this.p++;
      const inner = this.type();
      const n = { k: 'ptr', inner, op: c === 'P' ? '*' : c === 'R' ? '&' : '&&' };
      this.subs.push(n);
      return n;
    }
    if (c === 'C' || c === 'G') {
      this.p++; const inner = this.type();
      const n = { k: 'cplx', inner, word: c === 'C' ? ' _Complex' : ' _Imaginary' };
      this.subs.push(n); return n;
    }
    if (c === 'A') {
      this.p++;
      let dim = '';
      if (this.peek() !== '_') { if (/[0-9]/.test(this.peek())) dim = this.number(); else dim = this.expression(); }
      this.need('_');
      const inner = this.type();
      const n = { k: 'array', inner, dim };
      this.subs.push(n); return n;
    }
    if (c === 'M') {
      this.p++;
      const cls = this.type();
      const mem = this.type();
      const n = { k: 'memptr', cls, mem };
      this.subs.push(n); return n;
    }
    if (c === 'T') {
      if (/[sue]/.test(this.peek(1))) { this.p += 2; const nm = this.name(); this.subs.push(nm.node); return nm.node; }
      const t = this.templateParam();
      this.subs.push(t);
      if (this.peek() === 'I') { const args = this.templateArgs(); const n = { k: 'tmpl', name: t, args }; this.subs.push(n); return n; }
      return t;
    }
    if (c === 'S') {
      if (this.peek(1) === 't') {
        const nm = this.name();
        this.subs.push(nm.node);
        return nm.node;
      }
      const sub = this.substitution();
      if (this.peek() === 'I') {
        const args = this.templateArgs();
        const n = { k: 'tmpl', name: sub, args };
        this.subs.push(n); return n;
      }
      return sub;
    }
    if (c === 'N' || c === 'Z' || /[0-9]/.test(c)) {
      const nm = this.name();
      this.subs.push(nm.node);
      return nm.node;
    }
    fail();
  }

  functionType(q) {
    if (this.eat('Dx')) { /* noexcept transaction-safe */ }
    else if (this.eat('Do')) { /* noexcept */ }
    else if (this.peek() === 'D' && /[Ow]/.test(this.peek(1))) fail();
    this.need('F');
    this.eat('Y');
    const ret = this.type();
    const params = [];
    let ref = '';
    for (;;) {
      if (this.eat('E')) break;
      if (this.peek() === 'R' && this.peek(1) === 'E') { this.p += 2; ref = ' &'; break; }
      if (this.peek() === 'O' && this.peek(1) === 'E') { this.p += 2; ref = ' &&'; break; }
      if (this.p >= this.s.length) fail();
      params.push(this.type());
    }
    const pl = params.length === 1 && params[0].k === 'name' && params[0].s === 'void' ? [] : params;
    const n = { k: 'ftype', ret, params: pl, cv: q.length ? ' ' + q.slice().reverse().join(' ') : '', ref };
    this.subs.push(n);
    return n;
  }

  // ---------------- printing ----------------
  print(n) { this.packIdx = null; return this.str(n); }

  resolve(n) {
    let guard = 0;
    while (n && n.k === 'tparam') {
      if (!n.env || n.idx >= n.env.length || guard++ > 64) fail();
      n = n.env[n.idx];
    }
    if (n && n.k === 'pack' && this.packIdx !== null && n === this.curPack) {
      if (this.packIdx >= n.els.length) fail();
      return this.resolve(n.els[this.packIdx]);
    }
    return n;
  }

  args(list) {
    const out = [];
    for (const a of list) {
      const r = this.resolve(a);
      if (r && r.k === 'pack') { for (const e of r.els) { const s = this.str(e); if (s !== '') out.push(s); } continue; }
      if (r && r.k === 'expand') { out.push(...this.expandList(r)); continue; }
      out.push(this.str(a));
    }
    return out.join(', ');
  }

  expandList(e) {
    const pack = this.findPackLen(e.inner, 0);
    if (pack === null) return [this.str(e.inner)];
    const out = [];
    const save = this.packIdx, saveP = this.curPack;
    this.curPack = pack;
    for (let i = 0; i < pack.els.length; i++) { this.packIdx = i; out.push(this.str(e.inner)); }
    this.packIdx = save; this.curPack = saveP;
    return out;
  }

  findPackLen(n, depth) {
    if (!n || depth > 64) return null;
    if (n.k === 'tparam') { const r = n.env && n.env[n.idx]; if (r && r.k === 'pack') return r; return r ? this.findPackLen(r, depth + 1) : null; }
    for (const key of ['inner', 'ret', 'name', 'cls', 'mem']) { if (n[key] && typeof n[key] === 'object') { const v = this.findPackLen(n[key], depth + 1); if (v !== null) return v; } }
    for (const key of ['params', 'args', 'parts', 'els']) if (Array.isArray(n[key])) for (const x of n[key]) { const v = this.findPackLen(x, depth + 1); if (v !== null) return v; }
    if (n.k === 'cat') for (const it of n.items) {
      if (typeof it === 'string') continue;
      const xs = it.list ? it.list : [it];
      for (const x of xs) { const v = this.findPackLen(x, depth + 1); if (v !== null) return v; }
    }
    return null;
  }

  params(list) {
    const out = [];
    for (const a of list) {
      const r = this.resolve(a);
      if (r && r.k === 'expand') { out.push(...this.expandList(r)); continue; }
      if (a.k === 'expand') { out.push(...this.expandList(a)); continue; }
      out.push(this.str(a));
    }
    return out.join(', ');
  }

  str(n) { return this.left(n) + this.right(n); }

  nameStr(n) {
    n = this.resolve(n);
    switch (n.k) {
      case 'name': return n.s;
      case 'nested': {
        const ps = n.parts.map(x => this.nameStr(x));
        // std::string etc. followed by ctor/dtor -> expanded form
        if (n.parts.length >= 2 && n.parts[0].stdFull && n.parts.length > 1) ps[0] = expandIfCtor(n.parts[0], n.parts[1]) ? n.parts[0].stdFull : ps[0];
        return ps.join('::');
      }
      case 'tmpl': {
        const a = this.args(n.args);
        return this.nameStr(n.name) + '<' + a + (a.endsWith('>') ? ' >' : '>');
      }
      case 'abi': return this.nameStr(n.inner) + '[abi:' + n.tag + ']';
      case 'conv': return 'operator ' + this.str(n.t);
      case 'lambda': return "'lambda" + n.n + "'(" + this.params(n.params) + ')';
      case 'local': return this.str(n.enc) + '::' + this.nameStr(n.entity);
      default: return this.str(n);
    }
  }

  left(n) {
    n = this.resolve(n);
    switch (n.k) {
      case 'name': case 'nested': case 'tmpl': case 'abi': case 'conv': case 'lambda': case 'local': return this.nameStr(n);
      case 'qual': {
        const inner = this.resolve(n.inner);
        if (inner.k === 'ftype') return this.left(inner);
        return this.left(inner) + ' ' + n.q.slice().reverse().join(' ');
      }
      case 'ptr': {
        let inner = this.resolve(n.inner);
        // reference collapsing
        if ((n.op === '&' || n.op === '&&') && inner.k === 'ptr' && (inner.op === '&' || inner.op === '&&')) {
          const op = n.op === '&' || inner.op === '&' ? '&' : '&&';
          return this.left({ k: 'ptr', op, inner: inner.inner });
        }
        const core = this.stripQual(inner);
        if (core.k === 'ftype' || core.k === 'array') return this.left(inner) + (core.k === 'array' ? ' (' : '(') + n.op;
        if (inner.k === 'memptr' && this.resolve(inner.mem).k === 'ftype') return this.left(inner) + n.op;
        return this.left(inner) + n.op;
      }
      case 'cplx': return this.left(n.inner) + n.word;
      case 'array': return this.left(n.inner);
      case 'ftype': { const l = this.left(n.ret); return l + (l.endsWith('(') ? '' : ' '); }
      case 'memptr': {
        const mem = this.resolve(n.mem);
        if (mem.k === 'ftype') return this.left(mem) + '(' + this.str(n.cls) + '::*';
        return this.left(mem) + ' ' + this.str(n.cls) + '::*';
      }
      case 'expand': return this.expandList(n).join(', ');
      case 'pack': return n.els.map(e => this.str(e)).filter(s => s !== '').join(', ');
      case 'castlit': return '(' + this.str(n.t) + ')' + n.v;
      case 'cat': return this.catStr(n);
      case 'bin': {
        const assign = n.prec === 17;
        const body = this.operand(n.l, n.prec, !assign) + (n.op === ',' ? '' : ' ') + n.op + ' ' + this.operand(n.r, n.prec, assign);
        return (n.op === '>' || n.op === '>>') ? '(' + body + ')' : body;
      }
      case 'un': return n.op + this.operand(n.e, 2, false);
      case 'mem': return this.operand(n.l, 1, true) + n.op + this.operand(n.r, 1, false);
      case 'packexp': {
        const pack = this.findPackLen(n.inner, 0);
        if (pack === null) { const r = this.resolve(n.inner); if (r && r.k === 'pack') return r.els.map(e => this.str(e)).join(', '); return this.str(n.inner); }
        return this.expandList({ inner: n.inner }).join(', ');
      }
      case 'special': return n.pre + this.str(n.inner);
      case 'special2': return n.pre + this.str(n.a) + n.mid + this.str(n.b);
      case 'fn': {
        let s = '';
        if (n.ret) { const l = this.left(n.ret); s = l + (l.endsWith('(') ? '' : ' '); }
        return s + this.nameStr(n.name) + '(' + this.params(n.params) + ')' + (n.cv || '') + (n.ref || '') + (n.ret ? this.right(n.ret) : '');
      }
      default: fail();
    }
  }

  right(n) {
    n = this.resolve(n);
    switch (n.k) {
      case 'qual': { const inner = this.resolve(n.inner); if (inner.k === 'ftype') return this.right(inner) + ' ' + n.q.slice().reverse().join(' '); return this.right(inner); }
      case 'ptr': {
        let inner = this.resolve(n.inner);
        if ((n.op === '&' || n.op === '&&') && inner.k === 'ptr' && (inner.op === '&' || inner.op === '&&')) return this.right({ k: 'ptr', op: '&', inner: inner.inner });
        const core = this.stripQual(inner);
        if (core.k === 'ftype' || core.k === 'array') return ')' + this.right(inner);
        return this.right(inner);
      }
      case 'cplx': return this.right(n.inner);
      case 'array': return ' [' + this.dimStr(n.dim) + ']' + this.rightArr(n.inner);
      case 'ftype': return '(' + this.params(n.params) + ')' + n.cv + n.ref + this.right(n.ret);
      case 'memptr': { const mem = this.resolve(n.mem); if (mem.k === 'ftype') return ')' + this.right(mem); return this.right(mem); }
      default: return '';
    }
  }

  operand(e, P, strict) {
    const r = this.resolve(e);
    const prec = (r && r.prec) || 0;
    const s = this.str(e);
    return prec >= P + (strict ? 1 : 0) ? '(' + s + ')' : s;
  }

  dimStr(d) { return typeof d === 'string' ? d : this.str(d); }

  catStr(n) {
    let out = '';
    for (const it of n.items) {
      if (typeof it === 'string') out += it;
      else if (it.list) out += it.list.map(x => this.str(x)).join(it.sep || ', ');
      else out += this.str(it);
    }
    return out;
  }

  stripQual(n) { let c = n, g = 0; while (c && c.k === 'qual' && g++ < 64) c = this.resolve(c.inner); return c; }

  rightArr(n) {
    const r = this.resolve(n);
    if (r.k === 'array') return '[' + this.dimStr(r.dim) + ']' + this.rightArr(r.inner);
    return this.right(r);
  }
}

function baseName(n) {
  if (!n) return null;
  if (n.stdBase) return n.stdBase;
  if (n.k === 'name') return n.s.replace(/^.*::/, '');
  if (n.k === 'nested') return baseName(n.parts[n.parts.length - 1]);
  if (n.k === 'tmpl') return baseName(n.name);
  if (n.k === 'abi') return baseName(n.inner);
  return null;
}
function expandIfCtor(sub, next) {
  if (!sub.stdBase || sub.s === 'std::allocator' || sub.s === 'std::basic_string') return false;
  let n = next;
  while (n && (n.k === 'tmpl' || n.k === 'abi')) n = n.k === 'tmpl' ? n.name : n.inner;
  return !!n && n.k === 'name' && (n.s === sub.stdBase || n.s === '~' + sub.stdBase);
}

export function _itaniumFailPos(name) {
  const p = new Itanium(name.startsWith('__Z') ? name.slice(1) : name);
  try { p.mangled(); return -1; } catch { return p.p; }
}

export function demangleItanium(name) {
  let s = name;
  if (s.startsWith('__Z')) s = s.slice(1);
  if (!s.startsWith('_Z')) return null;
  try {
    const p = new Itanium(s);
    const out = p.mangled();
    return out;
  } catch (e) {
    if (e instanceof Fail || e instanceof RangeError) return null;
    return null;
  }
}

// ---------------------------------------------------------------------------
// Rust legacy (Itanium-shaped with a 17h<hash>E suffix)
// ---------------------------------------------------------------------------
const RUST_ESC = { SP: '@', BP: '*', RF: '&', LT: '<', GT: '>', LP: '(', RP: ')', C: ',' };
function rustLegacyUnescape(id) {
  let s = id;
  if (s.startsWith('_$')) s = s.slice(1);
  let out = '';
  let i = 0;
  while (i < s.length) {
    if (s[i] === '.') {
      if (s[i + 1] === '.') { out += '::'; i += 2; } else { out += '.'; i++; }
      continue;
    }
    if (s[i] === '$') {
      const j = s.indexOf('$', i + 1);
      if (j < 0) return null;
      const esc = s.slice(i + 1, j);
      if (RUST_ESC[esc]) out += RUST_ESC[esc];
      else if (/^u[0-9a-f]+$/.test(esc)) { const cp = parseInt(esc.slice(1), 16); if (cp > 0x10ffff) return null; out += String.fromCodePoint(cp); }
      else return null;
      i = j + 1;
      continue;
    }
    out += s[i]; i++;
  }
  return out;
}

export function demangleRustLegacy(name) {
  let s = name;
  if (s.startsWith('__ZN')) s = s.slice(1);
  if (!s.startsWith('_ZN')) return null;
  let p = 3; const parts = [];
  while (p < s.length && s[p] !== 'E') {
    const st = p;
    while (/[0-9]/.test(s[p] || '')) p++;
    if (st === p) return null;
    const len = Number(s.slice(st, p));
    if (!len || p + len > s.length) return null;
    parts.push(s.substr(p, len)); p += len;
  }
  if (s[p] !== 'E') return null;
  const rest = s.slice(p + 1);
  if (rest && !rest.startsWith('.')) return null;
  if (!parts.length || !/^h[0-9a-f]{16}$/.test(parts[parts.length - 1])) return null;
  const un = parts.map(rustLegacyUnescape);
  if (un.some(x => x === null)) return null;
  return un.join('::') + (rest ? ' (' + rest + ')' : '');
}

// ---------------------------------------------------------------------------
// Rust v0
// ---------------------------------------------------------------------------
const RUST_BASIC = { a: 'i8', b: 'bool', c: 'char', d: 'f64', e: 'str', f: 'f32', h: 'u8', i: 'isize', j: 'usize', l: 'i32', m: 'u32', n: 'i128', o: 'u128',
  s: 'i16', t: 'u16', u: '()', v: '...', x: 'i64', y: 'u64', z: '!', p: '_' };

class RustV0 {
  constructor(s) { this.s = s; this.p = 0; this.depth = 0; this.boundLifetimes = 0; }
  peek() { return this.s[this.p] || ''; }
  eat(c) { if (this.s[this.p] === c) { this.p++; return true; } return false; }
  next() { if (this.p >= this.s.length) fail(); return this.s[this.p++]; }
  b62() {
    if (this.eat('_')) return 0;
    let v = 0;
    for (;;) {
      const c = this.next();
      if (c === '_') return v + 1;
      let d;
      if (c >= '0' && c <= '9') d = c.charCodeAt(0) - 48;
      else if (c >= 'a' && c <= 'z') d = c.charCodeAt(0) - 87;
      else if (c >= 'A' && c <= 'Z') d = c.charCodeAt(0) - 29;
      else fail();
      v = v * 62 + d;
    }
  }
  optB62(tag) { if (!this.eat(tag)) return 0; return this.b62() + 1; }
  decimal() {
    const st = this.p;
    if (this.peek() === '0') { this.p++; return 0; }
    while (/[0-9]/.test(this.peek())) this.p++;
    if (st === this.p) fail();
    return Number(this.s.slice(st, this.p));
  }
  ident() {
    const dis = this.optB62('s');
    const puny = this.eat('u');
    let len = this.decimal();
    this.eat('_');
    if (this.p + len > this.s.length) fail();
    let name = this.s.substr(this.p, len); this.p += len;
    if (puny) name = punycodeDecode(name);
    return { name, dis };
  }
  backref(fn) {
    const st = this.p - 1;
    const i = this.b62();
    if (i >= st) fail();
    if (++this.depth > 200) fail();
    const save = this.p; this.p = i;
    const out = fn();
    this.p = save; this.depth--;
    return out;
  }
  path(inValue) {
    const tag = this.next();
    switch (tag) {
      case 'C': { const id = this.ident(); return id.name; }
      case 'M': { this.optB62('s'); this.path(false); const t = this.type(); return '<' + t + '>'; }
      case 'X': { this.optB62('s'); this.path(false); const t = this.type(); const tr = this.path(false); return '<' + t + ' as ' + tr + '>'; }
      case 'Y': { const t = this.type(); const tr = this.path(false); return '<' + t + ' as ' + tr + '>'; }
      case 'N': {
        const ns = this.next();
        const parent = this.path(inValue);
        const id = this.ident();
        if (ns >= 'A' && ns <= 'Z') {
          const kind = ns === 'C' ? 'closure' : ns === 'S' ? 'shim' : ns;
          return parent + '::{' + kind + (id.name ? ':' + id.name : '') + '#' + id.dis + '}';
        }
        if (!id.name) return parent;
        return parent + '::' + id.name;
      }
      case 'I': {
        const base = this.path(inValue);
        const args = [];
        while (!this.eat('E')) args.push(this.genericArg());
        return base + (inValue ? '::' : '') + '<' + args.join(', ') + '>';
      }
      case 'B': return this.backref(() => this.path(inValue));
      default: fail();
    }
  }
  lifetime(i) {
    if (i === 0) return "'_";
    const depth = this.boundLifetimes - i;
    if (depth < 0) fail();
    return depth < 26 ? "'" + String.fromCharCode(97 + depth) : "'_" + depth;
  }
  genericArg() {
    if (this.eat('L')) return this.lifetime(this.b62());
    if (this.eat('K')) return this.konst();
    return this.type();
  }
  binder(fn) {
    const n = this.optB62('G');
    const save = this.boundLifetimes;
    let pre = '';
    if (n) {
      const names = [];
      for (let i = 0; i < n; i++) { this.boundLifetimes++; names.push(this.lifetime(1)); }
      pre = 'for<' + names.join(', ') + '> ';
    }
    const out = fn(pre);
    this.boundLifetimes = save;
    return out;
  }
  type() {
    const c = this.next();
    if (RUST_BASIC[c]) return RUST_BASIC[c];
    switch (c) {
      case 'R': case 'Q': {
        let lt = '';
        if (this.eat('L')) { const i = this.b62(); if (i) lt = this.lifetime(i) + ' '; }
        return '&' + lt + (c === 'Q' ? 'mut ' : '') + this.type();
      }
      case 'P': return '*const ' + this.type();
      case 'O': return '*mut ' + this.type();
      case 'A': { const t = this.type(); const k = this.konst(); return '[' + t + '; ' + k + ']'; }
      case 'S': return '[' + this.type() + ']';
      case 'T': { const ts = []; while (!this.eat('E')) ts.push(this.type()); return '(' + ts.join(', ') + (ts.length === 1 ? ',' : '') + ')'; }
      case 'F': return this.binder((pre) => {
        let s = pre;
        if (this.eat('U')) s += 'unsafe ';
        if (this.eat('K')) {
          let abi;
          if (this.eat('C')) abi = 'C'; else { const id = this.ident(); abi = id.name.replace(/_/g, '-'); }
          s += 'extern "' + abi + '" ';
        }
        const args = [];
        while (!this.eat('E')) args.push(this.type());
        const ret = this.type();
        return s + 'fn(' + args.join(', ') + ')' + (ret === '()' ? '' : ' -> ' + ret);
      });
      case 'D': {
        const bounds = this.binder((pre) => {
          const traits = [];
          while (!this.eat('E')) {
            let p = this.path(false);
            const assoc = [];
            while (this.eat('p')) { const id = this.ident(); assoc.push(id.name + ' = ' + this.type()); }
            if (assoc.length) p = p.endsWith('>') ? p.slice(0, -1) + ', ' + assoc.join(', ') + '>' : p + '<' + assoc.join(', ') + '>';
            traits.push(p);
          }
          return pre + traits.join(' + ');
        });
        if (!this.eat('L')) fail();
        const lt = this.b62();
        return 'dyn ' + bounds + (lt ? ' + ' + this.lifetime(lt) : '');
      }
      case 'B': return this.backref(() => this.type());
      default: this.p--; return this.path(false);
    }
  }
  konst() {
    if (this.eat('B')) return this.backref(() => this.konst());
    if (this.eat('p')) return '_';
    const t = this.next();
    const neg = this.eat('n');
    const st = this.p;
    while (/[0-9a-f]/.test(this.peek())) this.p++;
    const hex = this.s.slice(st, this.p);
    if (!this.eat('_')) fail();
    const v = hex ? BigInt('0x' + hex) : 0n;
    if (t === 'b') { if (v > 1n) fail(); return v ? 'true' : 'false'; }
    if (t === 'c') { if (v > 0x10ffffn) fail(); return "'" + String.fromCodePoint(Number(v)) + "'"; }
    if ('hmtyjoalsxin'.includes(t)) return (neg ? '-' : '') + v.toString();
    fail();
  }
}

function punycodeDecode(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
  const out = [];
  let i = 0, n = 128, bias = 72;
  const d = input.lastIndexOf('_');
  let pos = 0;
  if (d >= 0) { for (let j = 0; j < d; j++) out.push(input.charCodeAt(j)); pos = d + 1; }
  const adapt = (delta, numPoints, first) => {
    delta = first ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) { delta = Math.floor(delta / (base - tMin)); k += base; }
    return k + Math.floor((base - tMin + 1) * delta / (delta + skew));
  };
  while (pos < input.length) {
    const oldi = i; let w = 1;
    for (let k = base; ; k += base) {
      if (pos >= input.length) fail();
      const c = input.charCodeAt(pos++);
      const digit = c >= 97 && c <= 122 ? c - 97 : c >= 48 && c <= 57 ? c - 22 : fail();
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
      if (w > 1e12) fail();
    }
    bias = adapt(i - oldi, out.length + 1, oldi === 0);
    n += Math.floor(i / (out.length + 1));
    i %= out.length + 1;
    out.splice(i, 0, n);
    i++;
  }
  return String.fromCodePoint(...out);
}

export function demangleRustV0(name) {
  let s = name;
  if (s.startsWith('__R')) s = s.slice(1);
  if (!s.startsWith('_R')) return null;
  s = s.slice(2);
  const dot = s.indexOf('.');
  let suffix = '';
  if (dot >= 0) { suffix = s.slice(dot); s = s.slice(0, dot); }
  try {
    const p = new RustV0(s);
    if (/[0-9]/.test(p.peek())) p.decimal();
    const out = p.path(true);
    if (p.p < s.length) p.path(false); // instantiating crate
    if (p.p !== s.length) return null;
    return out + (suffix ? ' (' + suffix + ')' : '');
  } catch { return null; }
}

// ---- MSVC (Microsoft C++) -------------------------------------------------
// Qualified names (namespaces, classes, templates, back references,
// constructors / destructors / operators, conversion operators), parameter
// lists (common and class types, pointers, references, function pointers,
// by-value class returns) and string literals (??_C). A name whose signature
// cannot be decoded is shown as "qualified::name(...)"; nothing is guessed.
const MS_OPS = { '2': 'operator new', '3': 'operator delete', '4': 'operator=', '5': 'operator>>', '6': 'operator<<', '7': 'operator!', '8': 'operator==', '9': 'operator!=', A: 'operator[]', B: '#conv', C: 'operator->', D: 'operator*', E: 'operator++', F: 'operator--', G: 'operator-', H: 'operator+', I: 'operator&', J: 'operator->*', K: 'operator/', L: 'operator%', M: 'operator<', N: 'operator<=', O: 'operator>', P: 'operator>=', Q: 'operator,', R: 'operator()', S: 'operator~', T: 'operator^', U: 'operator|', V: 'operator&&', W: 'operator||', X: 'operator*=', Y: 'operator+=', Z: 'operator-=' };
const MS_OPS_U = { '0': 'operator/=', '1': 'operator%=', '2': 'operator>>=', '3': 'operator<<=', '4': 'operator&=', '5': 'operator|=', '6': 'operator^=', '7': "`vftable'", '8': "`vbtable'", '9': "`vcall'", A: "`typeof'", B: "`local static guard'", D: "`vbase destructor'", E: "`vector deleting destructor'", F: "`default constructor closure'", G: "`scalar deleting destructor'", U: 'operator new[]', V: 'operator delete[]' };
const MS_TYPES = { X: 'void', D: 'char', C: 'signed char', E: 'unsigned char', F: 'short', G: 'unsigned short', H: 'int', I: 'unsigned int', J: 'long', K: 'unsigned long', M: 'float', N: 'double', O: 'long double' };
const MS_TYPES_U = { N: 'bool', J: '__int64', K: 'unsigned __int64', W: 'wchar_t', S: 'char16_t', U: 'char32_t', Q: 'char8_t' };
class MsParser {
  constructor(s) { this.s = s; this.p = 0; this.names = []; this.types = []; }
  peek(k = 0) { return this.s[this.p + k] || ''; }
  next() { if (this.p >= this.s.length) throw new Error('eof'); return this.s[this.p++]; }
  expect(c) { if (this.next() !== c) throw new Error('expected ' + c); }
  ident() { const e = this.s.indexOf('@', this.p); if (e < 0) throw new Error('ident'); const id = this.s.slice(this.p, e); this.p = e + 1; return id; }
  remember(n) { if (this.names.length < 10 && !this.names.includes(n)) this.names.push(n); }
  fragment() {
    const c = this.peek();
    if (/[0-9]/.test(c)) { this.p++; const n = this.names[+c]; if (n == null) throw new Error('backref'); return n; }
    if (c === '?' && this.peek(1) === '$') {
      this.p += 2;
      const savedN = this.names, savedT = this.types;
      this.names = []; this.types = [];
      const nm = this.ident(); this.names.push(nm);
      const args = [];
      while (this.peek() !== '@') { args.push(this.templateArg()); if (args.length > 64) throw new Error('targs'); }
      this.p++;
      this.names = savedN; this.types = savedT;
      const out = nm + '<' + args.join(',') + '>';
      this.remember(out);
      return out;
    }
    if (c === '?') { this.p++; return '?' + this.special(); }
    const id = this.ident();
    this.remember(id);
    return id;
  }
  templateArg() {
    if (this.peek() === '$') {
      this.p++;
      const k = this.next();
      if (k === '0') return String(this.number());
      throw new Error('targ');
    }
    return this.argType();
  }
  number() {
    let neg = false;
    if (this.peek() === '?') { neg = true; this.p++; }
    const c = this.next();
    if (/[0-9]/.test(c)) return (neg ? -1 : 1) * (+c + 1);
    let v = 0, d = c;
    while (d !== '@') { if (d < 'A' || d > 'P') throw new Error('num'); v = v * 16 + (d.charCodeAt(0) - 65); d = this.next(); }
    return neg ? -v : v;
  }
  special() {
    const c = this.next();
    if (c === '_') { const d = this.next(); if (MS_OPS_U[d]) return MS_OPS_U[d]; throw new Error('special'); }
    if (c === '0') return '#ctor';
    if (c === '1') return '#dtor';
    if (MS_OPS[c]) return MS_OPS[c];
    throw new Error('special');
  }
  qualified() {
    const parts = [this.fragment()];
    while (this.peek() !== '@') { parts.push(this.fragment()); if (parts.length > 64) throw new Error('parts'); }
    this.p++;
    parts.reverse();
    const last = parts[parts.length - 1];
    const cls = parts.length > 1 ? parts[parts.length - 2].replace(/<.*$/, '') : '';
    if (last === '?#ctor') parts[parts.length - 1] = cls;
    else if (last === '?#dtor') parts[parts.length - 1] = '~' + cls;
    else if (last.startsWith('?')) parts[parts.length - 1] = last.slice(1);
    return parts.join('::');
  }
  cv(c) { return 'BJFN'.includes(c) ? ' const' : 'CGKO'.includes(c) ? ' volatile' : 'DHLP'.includes(c) ? ' const volatile' : ''; }
  // a parameter: encodings longer than one character are remembered for back references
  argType() {
    const c = this.peek();
    if (/[0-9]/.test(c)) { this.p++; const t = this.types[+c]; if (t == null) throw new Error('tback'); return t; }
    const st = this.p;
    const t = this.type();
    if (this.p - st > 1 && this.types.length < 10) this.types.push(t);
    return t;
  }
  params() {
    const args = [];
    if (this.peek() === 'X') { this.p++; return args; }
    for (;;) {
      const c = this.peek();
      if (c === '@') { this.p++; break; }
      if (c === 'Z') { this.p++; args.push('...'); break; }
      if (!c) throw new Error('eof');
      args.push(this.argType());
      if (args.length > 64) throw new Error('args');
    }
    return args;
  }
  funcType() { // after "6": calling convention, return type, parameters, throw spec
    this.next();
    const ret = this.returnType();
    const args = this.params();
    if (this.peek() === 'Z') this.p++;
    return { ret, args };
  }
  returnType() {
    if (this.peek() === '@') { this.p++; return null; }
    if (this.peek() === '?') { this.p++; this.next(); } // storage class of a by-value class return
    return this.type();
  }
  type() {
    const c = this.next();
    if (MS_TYPES[c]) return MS_TYPES[c];
    if (c === '_') { const d = this.next(); if (!MS_TYPES_U[d]) throw new Error('type_'); return MS_TYPES_U[d]; }
    if (c === 'P' || c === 'Q' || c === 'R' || c === 'S' || c === 'A' || c === 'B') {
      const top = c === 'Q' ? ' const' : c === 'R' ? ' volatile' : c === 'S' ? ' const volatile' : '';
      const ref = c === 'A' || c === 'B';
      if (this.peek() === '6') { // pointer / reference to function
        this.p++;
        const f = this.funcType();
        return `${f.ret || 'void'} (${ref ? '&' : '*'}${top})(${f.args.join(', ')})`;
      }
      while ('EIF'.includes(this.peek())) this.p++; // __ptr64 / __restrict / __unaligned
      const q = this.next();
      const inner = this.type();
      return inner + this.cv(q) + (ref ? ' &' : ' *') + top;
    }
    if (c === '$' && this.peek() === '$' && this.peek(1) === 'Q') { this.p += 2; while ('EIF'.includes(this.peek())) this.p++; const q = this.next(); return this.type() + this.cv(q) + ' &&'; }
    if (c === '$' && this.peek() === '$' && this.peek(1) === 'T') { this.p += 2; return 'std::nullptr_t'; }
    if (c === '?') { this.next(); return this.type(); } // cv-qualified by-value class (template args)
    if (c === 'V' || c === 'U' || c === 'T') return this.qualified();
    if (c === 'W') { this.next(); return this.qualified(); }
    throw new Error('type');
  }
}

// ??_C@_<w><len><hash>@<chars>@ -> string literal "..."
const MS_STR_SPECIAL = ',/\\:. \n\t\'-';
function msvcStringLiteral(name) {
  const m = /^\?\?_C@_([01])/.exec(name);
  if (!m) return null;
  const p = new MsParser(name);
  p.p = m[0].length;
  try {
    const len = p.number();
    p.number(); // hash
    const bytes = [];
    while (p.peek() !== '@') {
      const c = p.next();
      if (c !== '?') { bytes.push(c.charCodeAt(0)); continue; }
      const d = p.next();
      if (d === '$') { const a = p.next(), b = p.next(); bytes.push(((a.charCodeAt(0) - 65) << 4) | (b.charCodeAt(0) - 65)); }
      else if (/[0-9]/.test(d)) bytes.push(MS_STR_SPECIAL.charCodeAt(+d));
      else if (/[a-z]/.test(d)) bytes.push(0xe1 + d.charCodeAt(0) - 97);
      else if (/[A-Z]/.test(d)) bytes.push(0xc1 + d.charCodeAt(0) - 65);
      else throw new Error('esc');
    }
    const wide = m[1] === '1';
    let chars = [];
    if (wide) for (let i = 0; i + 1 < bytes.length; i += 2) chars.push((bytes[i] << 8) | bytes[i + 1]);
    else chars = bytes;
    const unit = wide ? 2 : 1;
    let trunc = chars.length * unit < len;
    if (chars.length && chars[chars.length - 1] === 0) { chars.pop(); } else if (!trunc) trunc = true;
    if (chars.length * unit + unit >= len) trunc = false;
    const txt = chars.map((x) => String.fromCharCode(x)).join('');
    return 'string literal ' + (wide ? 'L' : '') + JSON.stringify(txt).replace(/^"|"$/g, (q) => q) + (trunc ? '...' : '');
  } catch { return null; }
}

export function demangleMsvc(name) {
  if (typeof name !== 'string' || name[0] !== '?' || name.length > 4096) return null;
  if (name.startsWith('??_C@')) return msvcStringLiteral(name);
  // RTTI records of a class
  const rt = /^\?\?_R([234])(.+)$/.exec(name);
  if (rt) {
    const q = new MsParser(rt[2]);
    try {
      const cls = q.qualified();
      const what = { 2: 'RTTI Base Class Array', 3: 'RTTI Class Hierarchy Descriptor', 4: 'RTTI Complete Object Locator' }[rt[1]];
      return cls + "::`" + what + "'";
    } catch { return null; }
  }
  if (name.startsWith('??_R0?A')) {
    const q = new MsParser(name); q.p = 7;
    try { const t = q.type(); if (q.peek() === '@' && q.peek(1) === '8') return t + " `RTTI Type Descriptor'"; } catch { /* raw */ }
    return null;
  }
  const p = new MsParser(name);
  p.p = 1;
  let qname;
  try { qname = p.qualified(); } catch { return null; }
  const conv = qname.endsWith('#conv');
  const fail = () => (conv ? qname.replace(/#conv$/, 'operator <conversion>') : qname) + '(...)';
  try {
    const kind = p.next();
    if (/[0-9]/.test(kind)) { if (conv) return null; return qname; } // data
    if (!/[A-Z]/.test(kind)) return fail();
    const isStatic = 'CDKLST'.includes(kind);
    const free = kind === 'Y' || kind === 'Z';
    if (!free && !isStatic) { while ('EIF'.includes(p.peek())) p.p++; p.next(); } // this-pointer cv
    p.next(); // calling convention
    const ret = p.returnType();
    if (conv) { if (!ret) return fail(); qname = qname.replace(/#conv$/, 'operator ' + ret); }
    const args = p.params();
    if (p.peek() === 'Z') p.p++;
    if (p.p !== name.length) return fail();
    return qname + '(' + args.join(', ') + ')';
  } catch { return fail(); }
}

/** Demangle a C++ (Itanium or MSVC) or Rust symbol. Returns null when not demangled. */
export function demangle(name) {
  if (typeof name !== 'string' || name.length < 3 || name.length > 16384) return null;
  if (name[0] === '?') return demangleMsvc(name);
  const at = name.indexOf('@');
  if (at > 2 && /^_{1,2}[ZR]/.test(name)) { const d = demangle(name.slice(0, at)); return d ? d + name.slice(at) : null; }
  if (name.startsWith('_R') || name.startsWith('__R')) return demangleRustV0(name);
  if (name.startsWith('_ZN') || name.startsWith('__ZN')) {
    const r = demangleRustLegacy(name);
    if (r) return r;
  }
  if (name.startsWith('_Z') || name.startsWith('__Z')) return demangleItanium(name);
  return null;
}
