/**
 * Python pickle disassembler (protocols 0-5), modelled on pickletools.dis.
 *
 * Lists every opcode with offset, argument, stack depth and memo notes, and
 * statically simulates the pickle machine (without executing anything) to list
 * up front the imports and calls the pickle would make when loaded: GLOBAL /
 * STACK_GLOBAL / INST targets, REDUCE / NEWOBJ / NEWOBJ_EX / OBJ calls with
 * constant arguments, BUILD (__setstate__) and persistent ids. Dangerous
 * callables are flagged.
 *
 * Exports: VIEWERS, OPS, disassemblePickle(bytes) -> { ops, calls, imports, warnings, protocol }
 */

import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { fastHex, latin1, printableRange } from './serialUtil.js';

// code -> [name, argType, protocol]
const OPCODES = {
  0x28: ['MARK', null, 0], 0x2e: ['STOP', null, 0], 0x30: ['POP', null, 0], 0x31: ['POP_MARK', null, 1], 0x32: ['DUP', null, 0],
  0x46: ['FLOAT', 'floatnl', 0], 0x49: ['INT', 'decimalnl_short', 0], 0x4a: ['BININT', 'int4', 1], 0x4b: ['BININT1', 'uint1', 1],
  0x4c: ['LONG', 'decimalnl_long', 0], 0x4d: ['BININT2', 'uint2', 1], 0x4e: ['NONE', null, 0], 0x50: ['PERSID', 'stringnl_noescape', 0],
  0x51: ['BINPERSID', null, 1], 0x52: ['REDUCE', null, 0], 0x53: ['STRING', 'stringnl', 0], 0x54: ['BINSTRING', 'string4', 1],
  0x55: ['SHORT_BINSTRING', 'string1', 1], 0x56: ['UNICODE', 'unicodestringnl', 0], 0x58: ['BINUNICODE', 'unicodestring4', 1],
  0x61: ['APPEND', null, 0], 0x62: ['BUILD', null, 0], 0x63: ['GLOBAL', 'stringnl_noescape_pair', 0], 0x64: ['DICT', null, 0],
  0x7d: ['EMPTY_DICT', null, 1], 0x65: ['APPENDS', null, 1], 0x67: ['GET', 'decimalnl_short', 0], 0x68: ['BINGET', 'uint1', 1],
  0x69: ['INST', 'stringnl_noescape_pair', 0], 0x6a: ['LONG_BINGET', 'uint4', 1], 0x6c: ['LIST', null, 0], 0x5d: ['EMPTY_LIST', null, 1],
  0x6f: ['OBJ', null, 1], 0x70: ['PUT', 'decimalnl_short', 0], 0x71: ['BINPUT', 'uint1', 1], 0x72: ['LONG_BINPUT', 'uint4', 1],
  0x73: ['SETITEM', null, 0], 0x74: ['TUPLE', null, 0], 0x29: ['EMPTY_TUPLE', null, 1], 0x75: ['SETITEMS', null, 1],
  0x47: ['BINFLOAT', 'float8', 1],
  0x80: ['PROTO', 'uint1', 2], 0x81: ['NEWOBJ', null, 2], 0x82: ['EXT1', 'uint1', 2], 0x83: ['EXT2', 'uint2', 2], 0x84: ['EXT4', 'int4', 2],
  0x85: ['TUPLE1', null, 2], 0x86: ['TUPLE2', null, 2], 0x87: ['TUPLE3', null, 2], 0x88: ['NEWTRUE', null, 2], 0x89: ['NEWFALSE', null, 2],
  0x8a: ['LONG1', 'long1', 2], 0x8b: ['LONG4', 'long4', 2],
  0x42: ['BINBYTES', 'bytes4', 3], 0x43: ['SHORT_BINBYTES', 'bytes1', 3],
  0x8c: ['SHORT_BINUNICODE', 'unicodestring1', 4], 0x8d: ['BINUNICODE8', 'unicodestring8', 4], 0x8e: ['BINBYTES8', 'bytes8', 4],
  0x8f: ['EMPTY_SET', null, 4], 0x90: ['ADDITEMS', null, 4], 0x91: ['FROZENSET', null, 4], 0x92: ['NEWOBJ_EX', null, 4],
  0x93: ['STACK_GLOBAL', null, 4], 0x94: ['MEMOIZE', null, 4], 0x95: ['FRAME', 'uint8', 4],
  0x96: ['BYTEARRAY8', 'bytearray8', 5], 0x97: ['NEXT_BUFFER', null, 5], 0x98: ['READONLY_BUFFER', null, 5],
};

const DANGER = [
  [/^(os|posix|nt)\.(system|popen|popen[234]?|exec\w*|spawn\w*|fork\w*|startfile|kill|remove|unlink|rmdir|removedirs|rename|chmod|chown|putenv|setuid)$/, 'high'],
  [/^subprocess\./, 'high'],
  [/^(builtins|__builtin__)\.(eval|exec|execfile|compile|__import__|apply|input|breakpoint)$/, 'high'],
  [/^(builtins|__builtin__)\.(getattr|setattr|delattr|open|file|globals|locals|vars|type)$/, 'medium'],
  [/^(commands|popen2)\./, 'high'],
  [/^pty\.spawn$/, 'high'],
  [/^(runpy|code|codeop|pdb|timeit)\./, 'high'],
  [/^(importlib\.import_module|importlib\._bootstrap\.\w+|imp\.\w+)$/, 'high'],
  [/^(pickle|_pickle|cPickle|marshal|dill|cloudpickle|shelve|yaml)\.(loads?|Unpickler|load_all|unsafe_load|full_load)$/, 'high'],
  [/^(types\.(FunctionType|CodeType|LambdaType)|ctypes\.|_ctypes\.)/, 'high'],
  [/^(shutil\.(rmtree|move|copy\w*)|tempfile\.)/, 'medium'],
  [/^(socket|urllib\w*|http\.client|requests|ftplib|smtplib|telnetlib|webbrowser)\./, 'medium'],
  [/^(sys\.(exit|modules|settrace|setprofile)|operator\.(attrgetter|methodcaller|itemgetter))/, 'medium'],
  [/^(functools\.partial|torch\.(load|_utils\._rebuild\w*)|numpy\.core\.multiarray\._reconstruct|numpy\.load)/, 'low'],
];

class Stop extends Error {}

function pyRepr(v) {
  if (v === null) return 'None';
  if (v === true) return 'True';
  if (v === false) return 'False';
  if (typeof v === 'bigint') return v.toString();
  if (typeof v === 'number') return String(v);
  if (v instanceof Uint8Array) return "b'" + pyBytesBody(v) + "'";
  if (typeof v === 'string') return pyStr(v);
  if (typeof v === 'object' && v.float !== undefined) return pyFloat(v.float);
  return String(v);
}

function pyFloat(f) {
  if (Number.isNaN(f)) return 'nan';
  if (f === Infinity) return 'inf';
  if (f === -Infinity) return '-inf';
  let s = String(f);
  if (/e/.test(s)) s = s.replace(/e\+?/, 'e+').replace('e+-', 'e-');
  else if (!/\./.test(s)) s += '.0';
  return s;
}

function pyStr(s) {
  const q = s.includes("'") && !s.includes('"') ? '"' : "'";
  let out = '';
  for (const ch of s) {
    const c = ch.codePointAt(0);
    if (ch === '\\') out += '\\\\';
    else if (ch === q) out += '\\' + q;
    else if (ch === '\n') out += '\\n';
    else if (ch === '\r') out += '\\r';
    else if (ch === '\t') out += '\\t';
    else if (c < 0x20 || c === 0x7f) out += '\\x' + c.toString(16).padStart(2, '0');
    else if (c >= 0x80 && c < 0xa0) out += '\\x' + c.toString(16).padStart(2, '0');
    else out += ch;
  }
  return q + out + q;
}

function pyBytesBody(b) {
  const parts = [];
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    if (c === 0x5c) parts.push('\\\\');
    else if (c === 0x27) parts.push("\\'");
    else if (c === 10) parts.push('\\n');
    else if (c === 13) parts.push('\\r');
    else if (c === 9) parts.push('\\t');
    else if (c < 0x20 || c >= 0x7f) parts.push('\\x' + c.toString(16).padStart(2, '0'));
    else parts.push(String.fromCharCode(c));
  }
  return parts.join('');
}

function parsePyStringLiteral(s) {
  // Python 2/3 repr of a str as written by protocol 0 STRING: 'abc' or "abc" with escapes
  const q = s[0];
  if ((q !== "'" && q !== '"') || s[s.length - 1] !== q || s.length < 2) throw new Error('STRING argument is not quoted');
  const body = s.slice(1, -1);
  let out = '';
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c !== '\\') { out += c; continue; }
    const e = body[++i];
    if (e === 'n') out += '\n'; else if (e === 'r') out += '\r'; else if (e === 't') out += '\t';
    else if (e === 'a') out += '\x07'; else if (e === 'b') out += '\b'; else if (e === 'f') out += '\f'; else if (e === 'v') out += '\v';
    else if (e === 'x') { out += String.fromCharCode(parseInt(body.substr(i + 1, 2), 16)); i += 2; }
    else if (/[0-7]/.test(e)) { const m = /^[0-7]{1,3}/.exec(body.slice(i)); out += String.fromCharCode(parseInt(m[0], 8) & 0xff); i += m[0].length - 1; }
    else if (e === '\n') { /* line continuation */ }
    else if (e === '\\' || e === "'" || e === '"') out += e;
    else out += '\\' + e;
  }
  return out;
}

function rawUnicodeEscape(s) {
  return s.replace(/\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})/g, (m, a, b) => { try { return String.fromCodePoint(parseInt(a || b, 16)); } catch { return m; } });
}

function decodeUtf8(b) {
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { return new TextDecoder('utf-8').decode(b); }
}

export function disassemblePickle(bytes) {
  const b = bytes;
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const ops = [];
  const warnings = [];
  let p = 0;
  let protocol = 0;
  let stopped = false;
  let error = null;
  const need = (n, what) => { if (p + n > b.length) throw new Error('Truncated at offset ' + p + ' while reading ' + what + ' (needs ' + n + ' bytes, ' + (b.length - p) + ' left)'); };
  const line = (what) => {
    const e = b.indexOf(0x0a, p);
    if (e < 0) throw new Error('Truncated at offset ' + p + ': no newline terminating ' + what);
    const s = latin1(b, p, e);
    p = e + 1;
    return s;
  };
  const readArg = (type, name) => {
    switch (type) {
      case null: return undefined;
      case 'uint1': need(1, name); return b[p++];
      case 'uint2': need(2, name); { const v = dv.getUint16(p, true); p += 2; return v; }
      case 'int4': need(4, name); { const v = dv.getInt32(p, true); p += 4; return v; }
      case 'uint4': need(4, name); { const v = dv.getUint32(p, true); p += 4; return v; }
      case 'uint8': need(8, name); { const v = dv.getBigUint64(p, true); p += 8; return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v; }
      case 'float8': need(8, name); { const v = dv.getFloat64(p, false); p += 8; return { float: v }; }
      case 'floatnl': { const s = line(name).trim(); const v = parseFloat(s); if (!/^[-+]?(\d+\.?\d*([eE][-+]?\d+)?|\.\d+([eE][-+]?\d+)?|inf|nan|infinity)$/i.test(s)) throw new Error('Bad FLOAT literal ' + JSON.stringify(s) + ' before offset ' + p); return { float: /^[-+]?inf/i.test(s) ? (s[0] === '-' ? -Infinity : Infinity) : v }; }
      case 'decimalnl_short': {
        const s = line(name);
        if (name === 'INT' && s === '00') return false;
        if (name === 'INT' && s === '01') return true;
        if (!/^[-+]?\d+$/.test(s.trim())) throw new Error('Bad integer literal ' + JSON.stringify(s) + ' for ' + name + ' before offset ' + p);
        const v = BigInt(s.trim());
        return v >= -BigInt(Number.MAX_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
      }
      case 'decimalnl_long': {
        const s = line(name).trim().replace(/L$/, '');
        if (!/^[-+]?\d+$/.test(s)) throw new Error('Bad LONG literal ' + JSON.stringify(s) + ' before offset ' + p);
        const v = BigInt(s);
        return v >= -BigInt(Number.MAX_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
      }
      case 'long1': case 'long4': {
        let n;
        if (type === 'long1') { need(1, name); n = b[p++]; } else { need(4, name); n = dv.getInt32(p, true); p += 4; if (n < 0) throw new Error('Negative LONG4 length at offset ' + (p - 4)); }
        need(n, name + ' data');
        let v = 0n;
        for (let i = n - 1; i >= 0; i--) v = (v << 8n) | BigInt(b[p + i]);
        if (n && (b[p + n - 1] & 0x80)) v -= 1n << BigInt(8 * n);
        p += n;
        return v >= -BigInt(Number.MAX_SAFE_INTEGER) && v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
      }
      case 'stringnl': return parsePyStringLiteral(line(name).replace(/\r$/, ''));
      case 'stringnl_noescape': return line(name);
      case 'stringnl_noescape_pair': { const a = line(name + ' module'); const c = line(name + ' name'); return a + ' ' + c; }
      case 'unicodestringnl': return rawUnicodeEscape(line(name));
      case 'string1': case 'string4': case 'bytes1': case 'bytes4': case 'bytes8': case 'bytearray8': case 'unicodestring1': case 'unicodestring4': case 'unicodestring8': {
        let n;
        if (/1$/.test(type)) { need(1, name); n = b[p++]; }
        else if (/4$/.test(type)) { need(4, name); n = type === 'string4' ? dv.getInt32(p, true) : dv.getUint32(p, true); p += 4; if (n < 0) throw new Error('Negative length for ' + name + ' at offset ' + (p - 4)); }
        else { need(8, name); const big = dv.getBigUint64(p, true); p += 8; if (big > BigInt(b.length - p)) throw new Error(name + ' length ' + big + ' at offset ' + (p - 8) + ' exceeds the remaining ' + (b.length - p) + ' bytes'); n = Number(big); }
        need(n, name + ' data (' + n + ' bytes)');
        const d = b.subarray(p, p + n);
        p += n;
        if (type.startsWith('unicode')) return decodeUtf8(d);
        if (type.startsWith('string')) return latin1(d);
        return d;
      }
      default: throw new Error('internal: unknown arg type ' + type);
    }
  };
  while (p < b.length && !stopped) {
    const start = p;
    const code = b[p++];
    const def = OPCODES[code];
    if (!def) { error = 'Unknown opcode 0x' + code.toString(16).padStart(2, '0') + ' (' + JSON.stringify(String.fromCharCode(code)) + ') at offset ' + start; p = start; break; }
    let arg;
    try { arg = readArg(def[1], def[0]); } catch (e) { error = e.message; ops.push({ pos: start, code, name: def[0], arg: undefined, end: b.length, partial: true }); p = b.length; break; }
    ops.push({ pos: start, code, name: def[0], arg, end: p, proto: def[2] });
    if (def[0] === 'PROTO') protocol = arg;
    if (def[0] === 'STOP') stopped = true;
  }
  if (!stopped && !error) error = 'Pickle ended at offset ' + p + ' without a STOP opcode (truncated)';
  if (stopped && p < b.length) warnings.push((b.length - p) + ' trailing bytes after STOP at offset ' + p + (b[p] === 0x80 ? ' (looks like another pickle)' : '') + '.');
  return { ops, warnings, error, protocol, end: p };
}

// ---------------------------------------------------------------------------
// static simulation (no execution)
// ---------------------------------------------------------------------------
const MARK = { mark: true };

function symText(v, depth = 0) {
  if (depth > 12) return '...nested';
  if (v === MARK) return '<mark>';
  if (v === undefined) return '<?>';
  if (v && typeof v === 'object' && v.sym) {
    switch (v.sym) {
      case 'global': return v.name;
      case 'call': return symText(v.func, depth + 1) + '(' + v.args.map((a) => symText(a, depth + 1)).join(', ') + (v.kwargs ? (v.args.length ? ', ' : '') + '**' + symText(v.kwargs, depth + 1) : '') + ')';
      case 'new': return symText(v.cls, depth + 1) + '.__new__(' + [v.cls].concat(v.args).map((a) => symText(a, depth + 1)).join(', ') + ')';
      case 'list': return '[' + v.items.map((a) => symText(a, depth + 1)).join(', ') + ']';
      case 'tuple': return '(' + v.items.map((a) => symText(a, depth + 1)).join(', ') + (v.items.length === 1 ? ',' : '') + ')';
      case 'set': return (v.frozen ? 'frozenset(' : '') + '{' + v.items.map((a) => symText(a, depth + 1)).join(', ') + '}' + (v.frozen ? ')' : '');
      case 'dict': return '{' + v.items.map(([k, x]) => symText(k, depth + 1) + ': ' + symText(x, depth + 1)).join(', ') + '}';
      case 'built': return symText(v.obj, depth + 1);
      case 'ext': return '<extension code ' + v.code + '>';
      case 'pers': return 'persistent_load(' + symText(v.pid, depth + 1) + ')';
      case 'buffer': return '<out-of-band buffer>';
      default: return '<?>';
    }
  }
  if (v instanceof Uint8Array) return v.length > 64 ? "<bytes, " + v.length + " bytes>" : pyRepr(v);
  if (typeof v === 'string' && v.length > 200) return '<str, ' + v.length + ' chars: ' + pyStr(v.slice(0, 60)) + '...>';
  return pyRepr(v);
}

function simulate(ops) {
  const stack = [];
  const memo = new Map();
  const calls = [];
  const imports = [];
  const notes = new Array(ops.length);
  const warnings = [];
  let maxDepth = 0;
  let result;
  let resultSet = false;
  const popMark = () => {
    const items = [];
    while (stack.length) { const v = stack.pop(); if (v === MARK) return items.reverse(); items.push(v); }
    throw new Error('no MARK on the stack');
  };
  const pop = () => { if (!stack.length) throw new Error('stack underflow'); return stack.pop(); };
  const peek = () => { if (!stack.length) throw new Error('stack underflow'); return stack[stack.length - 1]; };
  ops.forEach((op, i) => {
    if (op.partial) return;
    let note = '';
    try {
      const a = op.arg;
      switch (op.name) {
        case 'MARK': stack.push(MARK); break;
        case 'STOP': { const v = pop(); note = 'result: ' + symText(v); if (resultSet === false) { result = v; resultSet = true; } break; }
        case 'POP': pop(); break;
        case 'POP_MARK': popMark(); break;
        case 'DUP': stack.push(peek()); break;
        case 'INT': case 'BININT': case 'BININT1': case 'BININT2': case 'LONG': case 'LONG1': case 'LONG4':
        case 'STRING': case 'BINSTRING': case 'SHORT_BINSTRING': case 'UNICODE': case 'BINUNICODE': case 'SHORT_BINUNICODE': case 'BINUNICODE8':
        case 'BINBYTES': case 'SHORT_BINBYTES': case 'BINBYTES8': case 'BYTEARRAY8': case 'FLOAT': case 'BINFLOAT':
          stack.push(a); break;
        case 'NONE': stack.push(null); break;
        case 'NEWTRUE': stack.push(true); break;
        case 'NEWFALSE': stack.push(false); break;
        case 'NEXT_BUFFER': stack.push({ sym: 'buffer' }); break;
        case 'READONLY_BUFFER': break;
        case 'EMPTY_LIST': stack.push({ sym: 'list', items: [] }); break;
        case 'EMPTY_TUPLE': stack.push({ sym: 'tuple', items: [] }); break;
        case 'EMPTY_DICT': stack.push({ sym: 'dict', items: [] }); break;
        case 'EMPTY_SET': stack.push({ sym: 'set', items: [] }); break;
        case 'LIST': stack.push({ sym: 'list', items: popMark() }); break;
        case 'TUPLE': stack.push({ sym: 'tuple', items: popMark() }); break;
        case 'TUPLE1': { const x = pop(); stack.push({ sym: 'tuple', items: [x] }); break; }
        case 'TUPLE2': { const y = pop(), x = pop(); stack.push({ sym: 'tuple', items: [x, y] }); break; }
        case 'TUPLE3': { const z = pop(), y = pop(), x = pop(); stack.push({ sym: 'tuple', items: [x, y, z] }); break; }
        case 'DICT': { const it = popMark(); const d = { sym: 'dict', items: [] }; for (let k = 0; k + 1 < it.length; k += 2) d.items.push([it[k], it[k + 1]]); stack.push(d); break; }
        case 'FROZENSET': stack.push({ sym: 'set', items: popMark(), frozen: true }); break;
        case 'APPEND': { const x = pop(); const l = peek(); if (l && l.items && l.sym !== 'dict') l.items.push(x); else if (l && (l.sym === 'call' || l.sym === 'new')) (l.appended = l.appended || []).push(x); break; }
        case 'APPENDS': { const it = popMark(); const l = peek(); if (l && l.items && l.sym !== 'dict') l.items.push(...it); else if (l && (l.sym === 'call' || l.sym === 'new')) (l.appended = l.appended || []).push(...it); break; }
        case 'ADDITEMS': { const it = popMark(); const l = peek(); if (l && l.items) l.items.push(...it); break; }
        case 'SETITEM': { const v = pop(), k = pop(); const d = peek(); if (d && d.sym === 'dict') d.items.push([k, v]); else if (d && (d.sym === 'call' || d.sym === 'new')) (d.setitems = d.setitems || []).push([k, v]); break; }
        case 'SETITEMS': { const it = popMark(); const d = peek(); const tgt = d && d.sym === 'dict' ? d.items : d && (d.sym === 'call' || d.sym === 'new') ? (d.setitems = d.setitems || []) : null; if (tgt) for (let k = 0; k + 1 < it.length; k += 2) tgt.push([it[k], it[k + 1]]); break; }
        case 'GET': case 'BINGET': case 'LONG_BINGET': {
          if (!memo.has(Number(a))) { warnings.push('Memo key ' + a + ' read at offset ' + op.pos + ' was never stored.'); stack.push(undefined); }
          else stack.push(memo.get(Number(a)));
          note = 'memo[' + a + ']';
          break;
        }
        case 'PUT': case 'BINPUT': case 'LONG_BINPUT': memo.set(Number(a), peek()); note = 'memo[' + a + '] = top'; break;
        case 'MEMOIZE': memo.set(memo.size, peek()); note = 'memo[' + (memo.size - 1) + '] = top'; break;
        case 'GLOBAL': case 'INST': {
          const [mod, ...rest] = String(a).split(' ');
          const name = mod + '.' + rest.join(' ');
          imports.push({ name, pos: op.pos, op: op.name });
          if (op.name === 'GLOBAL') stack.push({ sym: 'global', name });
          else { const args = popMark(); const c = { sym: 'call', func: { sym: 'global', name }, args }; calls.push({ pos: op.pos, op: 'INST', func: name, text: symText(c) }); stack.push(c); }
          break;
        }
        case 'STACK_GLOBAL': {
          const n = pop(), m = pop();
          const name = (typeof m === 'string' ? m : symText(m)) + '.' + (typeof n === 'string' ? n : symText(n));
          imports.push({ name, pos: op.pos, op: op.name, dynamic: typeof m !== 'string' || typeof n !== 'string' });
          stack.push({ sym: 'global', name });
          note = name;
          break;
        }
        case 'REDUCE': {
          const args = pop(), f = pop();
          const c = { sym: 'call', func: f, args: args && args.sym === 'tuple' ? args.items : [args] };
          calls.push({ pos: op.pos, op: 'REDUCE', func: f && f.sym === 'global' ? f.name : symText(f), text: symText(c) });
          stack.push(c);
          note = 'call ' + (f && f.sym === 'global' ? f.name : symText(f));
          break;
        }
        case 'NEWOBJ': {
          const args = pop(), cls = pop();
          const c = { sym: 'new', cls, args: args && args.sym === 'tuple' ? args.items : [args] };
          calls.push({ pos: op.pos, op: 'NEWOBJ', func: (cls && cls.sym === 'global' ? cls.name : symText(cls)) + '.__new__', text: symText(c) });
          stack.push(c);
          break;
        }
        case 'NEWOBJ_EX': {
          const kw = pop(), args = pop(), cls = pop();
          const c = { sym: 'new', cls, args: (args && args.sym === 'tuple' ? args.items : [args]).concat(kw && kw.items && kw.items.length ? [kw] : []) };
          calls.push({ pos: op.pos, op: 'NEWOBJ_EX', func: (cls && cls.sym === 'global' ? cls.name : symText(cls)) + '.__new__', text: symText(c) });
          stack.push(c);
          break;
        }
        case 'OBJ': {
          const it = popMark();
          const cls = it.shift();
          const c = { sym: 'call', func: cls, args: it };
          calls.push({ pos: op.pos, op: 'OBJ', func: cls && cls.sym === 'global' ? cls.name : symText(cls), text: symText(c) });
          stack.push(c);
          break;
        }
        case 'BUILD': {
          const state = pop(), obj = peek();
          if (obj && typeof obj === 'object' && obj.sym) (obj.states = obj.states || []).push(state);
          calls.push({ pos: op.pos, op: 'BUILD', func: (obj && obj.sym === 'call' && obj.func.sym === 'global' ? obj.func.name : obj && obj.sym === 'new' && obj.cls.sym === 'global' ? obj.cls.name : symText(obj)) + '.__setstate__', text: symText(obj) + '.__setstate__(' + symText(state) + ')' });
          break;
        }
        case 'EXT1': case 'EXT2': case 'EXT4': stack.push({ sym: 'ext', code: a }); calls.push({ pos: op.pos, op: op.name, func: 'copyreg extension ' + a, text: 'copyreg extension registry code ' + a }); break;
        case 'PERSID': { const v = { sym: 'pers', pid: a }; stack.push(v); calls.push({ pos: op.pos, op: op.name, func: 'persistent_load', text: symText(v) }); break; }
        case 'BINPERSID': { const pid = pop(); const v = { sym: 'pers', pid }; stack.push(v); calls.push({ pos: op.pos, op: op.name, func: 'persistent_load', text: symText(v) }); break; }
        case 'PROTO': case 'FRAME': break;
        default: break;
      }
    } catch (e) {
      warnings.push(op.name + ' at offset ' + op.pos + ': ' + e.message + '.');
    }
    if (stack.length > maxDepth) maxDepth = stack.length;
    notes[i] = { depth: stack.length, note };
  });
  // no STOP reached (truncated): the value on top of the stack is the best reconstruction
  if (!resultSet && stack.length) { result = stack[stack.length - 1] === MARK ? undefined : stack[stack.length - 1]; resultSet = stack.length > 0 && result !== undefined; }
  return { calls, imports, notes, warnings, maxDepth, memoSize: memo.size, result, resultSet };
}

/**
 * Value tree the opcodes describe, built from the static simulation. Callables are
 * never resolved or run: a REDUCE / INST / OBJ becomes a `module.name(args)` node and
 * NEWOBJ a `cls.__new__(args)` node, with BUILD states attached as children.
 * An object reached twice (memo) is shown once and then as a reference.
 */
function reconstructNode(key, v, seen, path, depth) {
  if (depth > 200) return node(key, 'depth limit', '...', { note: 'nesting deeper than 200' });
  if (v === undefined) return node(key, 'unknown', '?', { note: 'not reconstructable' });
  if (v === null) return node(key, 'None', 'None');
  if (v === MARK) return node(key, 'mark', '<mark>');
  if (typeof v === 'boolean') return node(key, 'bool', v ? 'True' : 'False');
  if (typeof v === 'bigint') return node(key, 'int', v.toString());
  if (typeof v === 'number') return node(key, Number.isInteger(v) && !Object.is(v, -0) ? 'int' : 'float', Number.isInteger(v) ? String(v) : pyFloat(v));
  if (typeof v === 'string') return node(key, 'str', v);
  if (v instanceof Uint8Array) {
    const nd = node(key, 'bytes', v.length > 4096 ? fastHex(v) : pyRepr(v), { note: v.length + ' bytes' + (v.length > 4096 ? ' (hex)' : '') });
    return nd;
  }
  if (typeof v !== 'object' || !v.sym) return node(key, typeof v, pyRepr(v));
  if (seen.has(v)) return node(key, 'reference', seen.get(v), { note: 'same object as ' + seen.get(v) });
  seen.set(v, path || key);
  const kid = (k, x) => reconstructNode(k, x, seen, (path ? path + '.' : '') + k, depth + 1);
  let nd;
  switch (v.sym) {
    case 'list': nd = node(key, 'list', undefined, { note: v.items.length + ' items', children: v.items.map((x, i) => kid(String(i), x)) }); break;
    case 'tuple': nd = node(key, 'tuple', undefined, { note: v.items.length + ' items', children: v.items.map((x, i) => kid(String(i), x)) }); break;
    case 'set': nd = node(key, v.frozen ? 'frozenset' : 'set', undefined, { note: v.items.length + ' items', children: v.items.map((x, i) => kid(String(i), x)) }); break;
    case 'dict': nd = node(key, 'dict', undefined, { note: v.items.length + ' keys', children: v.items.map(([k, x]) => kid(typeof k === 'string' ? k : symText(k), x)) }); break;
    case 'global': { nd = node(key, 'global', v.name); const sev = dangerOf(v.name); if (sev) nd.flag = sev; break; }
    case 'call': {
      const fname = v.func && v.func.sym === 'global' ? v.func.name : symText(v.func);
      nd = node(key, 'call', fname + '(' + v.args.map((a) => symText(a)).join(', ') + ')', { note: 'not executed', children: v.args.map((a, i) => kid('arg ' + i, a)) });
      if (v.func && v.func.sym !== 'global') nd.children.unshift(kid('callable', v.func));
      const sev = dangerOf(fname);
      if (sev) nd.flag = sev;
      break;
    }
    case 'new': {
      const cname = v.cls && v.cls.sym === 'global' ? v.cls.name : symText(v.cls);
      nd = node(key, 'object', cname + '.__new__(' + v.args.map((a) => symText(a)).join(', ') + ')', { note: 'not executed', children: v.args.map((a, i) => kid('arg ' + i, a)) });
      const sev = dangerOf(cname);
      if (sev) nd.flag = sev;
      break;
    }
    case 'ext': nd = node(key, 'extension', 'code ' + v.code, { note: 'copyreg extension registry' }); break;
    case 'pers': nd = node(key, 'persistent id', symText(v.pid), { note: 'persistent_load(...)', children: [kid('pid', v.pid)] }); break;
    case 'buffer': nd = node(key, 'buffer', '<out-of-band buffer>'); break;
    default: nd = node(key, v.sym, symText(v));
  }
  if (v.appended) { nd.children = nd.children || []; nd.children.push(node('appended items', 'list', undefined, { note: v.appended.length + ' items', children: v.appended.map((x, i) => kid(String(i), x)) })); }
  if (v.setitems) { nd.children = nd.children || []; nd.children.push(node('set items', 'dict', undefined, { note: v.setitems.length + ' keys', children: v.setitems.map(([k, x]) => kid(typeof k === 'string' ? k : symText(k), x)) })); }
  if (v.states) v.states.forEach((st, i) => { nd.children = nd.children || []; nd.children.push(kid(v.states.length > 1 ? 'state ' + (i + 1) : 'state', st)); });
  return nd;
}

function argText(op) {
  const a = op.arg;
  if (a === undefined) return undefined;
  if (op.name === 'GLOBAL' || op.name === 'INST') return pyStr(a);
  if (a instanceof Uint8Array) return pyRepr(a);
  return pyRepr(a);
}

function dangerOf(name) {
  for (const [re, sev] of DANGER) if (re.test(name)) return sev;
  return null;
}

export function parsePickle(bytes) {
  const res = result('Python pickle');
  const d = disassemblePickle(bytes);
  if (!d.ops.length) { res.warnings.push(d.error || 'No pickle opcodes found.'); return res; }
  const sim = simulate(d.ops);
  res.ok = !d.error || d.ops.length > 1;
  const protoOp = d.ops.find((o) => o.name === 'PROTO');
  const minProto = d.ops.reduce((m, o) => Math.max(m, o.proto || 0), 0);
  res.format = 'Python pickle (protocol ' + (protoOp ? protoOp.arg : minProto <= 1 ? (minProto === 1 ? '1' : '0') : minProto + '?') + ')';
  sum(res, 'Protocol', protoOp ? protoOp.arg : (minProto === 1 ? '1 (binary, no PROTO opcode)' : '0 (text)'));
  sum(res, 'Opcodes', d.ops.length);
  sum(res, 'Imports', sim.imports.length);
  sum(res, 'Calls', sim.calls.length);
  sum(res, 'Max stack depth', sim.maxDepth);
  sum(res, 'Memo entries', sim.memoSize || '');
  sum(res, 'Size', bytes.length + ' bytes' + (d.end < bytes.length ? ' (pickle ends at ' + d.end + ')' : ''));

  // imports and calls up front
  const ic = node('imports and calls this pickle would make', 'summary', undefined, { children: [], note: 'static analysis; nothing is executed' });
  const seenImp = new Set();
  for (const im of sim.imports) {
    const sev = dangerOf(im.name);
    const n = node(im.name, 'import', im.op, { raw: rng(im.pos, 1), note: 'offset ' + im.pos + (im.dynamic ? ', name built at runtime' : '') });
    if (sev) n.flag = sev;
    ic.children.push(n);
    if (!seenImp.has(im.name)) {
      seenImp.add(im.name);
      if (sev) finding(res, sev, 'Dangerous callable imported: ' + im.name, 'Loading this pickle resolves ' + im.name + ' (offset ' + im.pos + ').', 'offset ' + im.pos);
      else finding(res, 'info', 'Imports ' + im.name, 'Unpickling resolves this global; only safe if the class is trusted.', 'offset ' + im.pos);
    }
  }
  for (const c of sim.calls) {
    const sev = dangerOf(c.func.replace(/\.__(new|setstate)__$/, ''));
    const n = node(c.op + ' @' + c.pos, 'call', c.text, { raw: rng(c.pos, 1) });
    if (sev) { n.flag = sev; if (c.op === 'REDUCE' || c.op === 'INST' || c.op === 'OBJ') finding(res, 'high', 'Call to ' + c.func, c.text, 'offset ' + c.pos); }
    ic.children.push(n);
  }
  if (!ic.children.length) ic.note = 'none: plain data only';
  res.tree.children.push(ic);

  // reconstructed value (static; nothing executed)
  if (sim.resultSet) {
    const rv = reconstructNode('reconstructed value', sim.result, new Map(), '', 0);
    rv.help = 'Value tree the opcodes describe, built statically. Calls are shown as module.name(args) and are never executed; BUILD states appear as "state" children.';
    res.tree.children.push(rv);
  }

  // opcode listing
  const lst = node('opcodes', 'listing', undefined, { children: [], note: d.ops.length + ' opcodes' });
  let markDepth = 0;
  d.ops.forEach((op, i) => {
    const sim0 = sim.notes[i] || { depth: '?', note: '' };
    if (/^(POP_MARK|LIST|TUPLE|DICT|APPENDS|SETITEMS|ADDITEMS|FROZENSET|OBJ|INST)$/.test(op.name)) markDepth = Math.max(0, markDepth - 1);
    const indent = markDepth;
    if (op.name === 'MARK') markDepth++;
    const n = node(String(op.pos), op.name, argText(op), { raw: rng(op.pos, op.end - op.pos) });
    const notes = ['stack ' + sim0.depth];
    if (indent && op.name !== 'MARK') notes.push('mark level ' + indent);
    if (sim0.note) notes.push(sim0.note);
    if (op.arg instanceof Uint8Array) {
      notes.push(op.arg.length + ' bytes');
      if (printableRange(op.arg)) notes.push('text: ' + JSON.stringify(latin1(op.arg)));
      if (op.arg.length >= 2 && op.arg[0] === 0x80 && op.arg[1] >= 2 && op.arg[1] <= 5) { notes.push('nested pickle'); res.embedded.push({ label: 'nested pickle in ' + op.name + ' at offset ' + op.pos, bytes: op.arg.slice(), hint: 'pickle' }); }
      if (op.arg.length >= 4 && op.arg[0] === 0xac && op.arg[1] === 0xed) res.embedded.push({ label: 'Java serialization in ' + op.name + ' at offset ' + op.pos, bytes: op.arg.slice(), hint: 'java-serialization' });
      n.value = op.arg.length > 4096 ? fastHex(op.arg) : n.value;
      if (op.arg.length > 4096) n.type = op.name + ' (hex)';
    }
    if (op.partial) { n.flag = 'medium'; notes.push('truncated'); }
    n.note = notes.join('; ');
    if ((op.name === 'GLOBAL' || op.name === 'INST' || op.name === 'STACK_GLOBAL')) {
      const nm = op.name === 'STACK_GLOBAL' ? sim0.note : String(op.arg).replace(' ', '.');
      const sev = dangerOf(nm || '');
      if (sev) n.flag = sev;
    }
    lst.children.push(n);
  });
  res.tree.children.push(lst);
  if (d.end < bytes.length) res.tree.children.push(node('trailing bytes', 'bytes', fastHex(bytes.subarray(d.end)), { raw: rng(d.end, bytes.length - d.end), flag: 'low' }));
  if (d.end < bytes.length && bytes[d.end] === 0x80) res.embedded.push({ label: 'second pickle at offset ' + d.end, bytes: bytes.slice(d.end), hint: 'pickle' });
  if (d.error) res.warnings.push(d.error + '.');
  res.warnings.push(...d.warnings, ...sim.warnings);
  return res;
}

function looksLikePickle(b) {
  if (!b || b.length < 2) return 0;
  if (b[0] === 0x80 && b[1] >= 2 && b[1] <= 5) return b[b.length - 1] === 0x2e ? 0.97 : 0.75;
  // protocol 0 / 1: must end in STOP and start with a plausible opcode
  if (b[b.length - 1] === 0x2e && b.length >= 2 && OPCODES[b[0]] && OPCODES[b[0]][2] <= 1 && '(cdl]}NIFSVLUXJKMTq)G'.includes(String.fromCharCode(b[0]))) {
    const d = disassemblePickle(b.length > 65536 ? b.subarray(0, 65536) : b);
    if (!d.error && d.ops.length >= 2) return 0.7;
    if (b.length > 65536 && d.ops.length > 20) return 0.5;
  }
  return 0;
}

const pickleViewer = {
  id: 'pickle',
  label: 'Python pickle',
  group: 'Serialized objects',
  detect(bytes) { return looksLikePickle(bytes); },
  parse: safeParse('Python pickle', (bytes) => parsePickle(bytes)),
};

export const VIEWERS = [pickleViewer];

export const OPS = [
  { id: 'view_pickle', name: 'Pickle Disassembler', category: 'serialization', func: viewerOp(pickleViewer, 'Pickle Disassembler'), params: [] },
];
