// Serialized-object viewers: Java serialization, pickle, PHP serialize, Ruby Marshal.
// Fixtures (gzip + base64 JSON below) were produced by the reference tools themselves:
//  - java: streams written by OpenJDK 21 ObjectOutputStream (custom classes, writeObject,
//    externalizable, proxy, enums, all primitive arrays, nested stream, reset, java.net.URL);
//    javaRef = class names + serialVersionUIDs reported by ObjectInputStream.resolveClass /
//    resolveProxyClass while reading the same files back.
//  - pickle: pickle.dumps for protocols 0-5 plus hand-made opcode sequences; ops = the exact
//    (name, arg, pos) triples from pickletools.genops (Python 3.11).
//  - ruby: Marshal.dump (Ruby 2.6) with leaves = values walked from the live Ruby objects.
//  - PHP is not installed: PHP strings are hand-built from the PHP manual formats.
import { gunzipSync } from 'zlib';

const FIX = JSON.parse(gunzipSync(Buffer.from(`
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
8moI2bp2WvSHwtFSPyjHo5//LzPjorpLAQEA
`.replace(/\s+/g, ''), 'base64')).toString('utf8'));

const hexBytes = (h) => new Uint8Array(Buffer.from(h, 'hex'));
const enc = (s) => new TextEncoder().encode(s);

function walk(n, fn, path = '') { fn(n, path); for (const c of n.children || []) walk(c, fn, path + '/' + c.key); }
function find(n, pred) { let r = null; walk(n, (x, p) => { if (!r && pred(x, p)) r = x; }); return r; }

export async function run(t) {
  const J = await import('../../src/lib/viewers/javaSer.js');
  const P = await import('../../src/lib/viewers/pickle.js');
  const H = await import('../../src/lib/viewers/phpSer.js');
  const R = await import('../../src/lib/viewers/rubyMarshal.js');
  const T = await import('../../src/lib/viewers/tree.js');

  // ---------------- Java ----------------
  for (const [name, hex] of Object.entries(FIX.java)) {
    const r = J.parseJavaSerialization(hexBytes(hex));
    t.ok('java ' + name + ' ok', r.ok);
    const cp = r.tree.children.find((c) => c.key === 'classes present');
    const ours = cp ? cp.children.map((c) => c.key + '#' + c.value.replace('serialVersionUID ', '')).sort() : [];
    t.eq('java ' + name + ' classes + serialVersionUIDs match ObjectInputStream', ours.join(','), FIX.javaRef[name + '.ser'].split(',').sort().join(','));
  }
  {
    const r = J.parseJavaSerialization(hexBytes(FIX.java.person));
    const get = (k) => find(r.tree, (x) => x.key === k && x.type !== 'field');
    t.eq('java person name', get('name').value, 'Bob');
    t.ok('java person Alice present', !!find(r.tree, (x) => x.key === 'name' && x.value === 'Alice'));
    t.eq('java long field', get('big').value, '1234567890123');
    t.eq('java double field', get('score').value, '3.5');
    t.eq('java float field', get('f').value, '1.25');
    t.eq('java short field', get('sh').value, '-12');
    t.eq('java byte field', get('by').value, '-3');
    t.eq('java char field', get('ch').value, '"Z"');
    t.eq('java enum', get('color').value, 'Gen$Color.GREEN');
    t.ok('java back reference resolved', !!find(r.tree, (x) => x.key === 'self' && x.type === 'reference' && /-> object Gen\$Person/.test(x.note)));
    t.eq('java int[]', find(r.tree, (x) => x.key === 'data' && x.type === 'int[]').value, '[1, 2, 3]');
    t.ok('java superclass data first', r.tree.children[0].children.findIndex((c) => c.key === 'Gen$Base') < r.tree.children[0].children.findIndex((c) => c.key === 'Gen$Person'));
    const root = r.tree.children[0];
    t.eq('java raw range of top object', root.raw.offset, 4);
    t.eq('java raw length of top object', root.raw.length, hexBytes(FIX.java.person).length - 4);
    const text = await J.OPS[0].func(FIX.java.person);
    t.has('java op report title', text, 'Java Serialization Dump\n====');
    t.has('java op report class list', text, 'Gen$Base <class>: serialVersionUID 11');
  }
  {
    const r = J.parseJavaSerialization(hexBytes(FIX.java.custom));
    t.ok('java writeObject annotation block data', !!find(r.tree, (x) => x.type === 'blockdata' && x.value === '1122334400056578747261'));
    t.ok('java writeObject annotation object', !!find(r.tree, (x) => x.type === 'string' && x.value === 'obj-in-annotation'));
    t.ok('java writeObject without defaultWriteObject handled', r.warnings.some((w) => /Gen\$NoDefault.*annotation only/.test(w)));
    t.ok('java NoDefault block data', !!find(r.tree, (x) => x.type === 'blockdata' && x.value === '00000063'));
  }
  {
    const r = J.parseJavaSerialization(hexBytes(FIX.java.ext));
    t.ok('java externalizable block data', !!find(r.tree, (x) => x.type === 'blockdata' && x.value === '0000004d0003657874'));
    t.ok('java externalizable nested int[]', !!find(r.tree, (x) => x.type === 'int[]' && x.value === '[9]'));
  }
  {
    const r = J.parseJavaSerialization(hexBytes(FIX.java.proxy));
    t.ok('java proxy class desc', !!find(r.tree, (x) => x.type === 'proxyclassdesc' && x.value === 'Proxy[Gen$Hello]'));
    t.ok('java proxy finding', r.findings.some((f) => /proxy/i.test(f.title)));
  }
  {
    const r = J.parseJavaSerialization(hexBytes(FIX.java.collections));
    for (const [k, v] of [['long[]', '[1, -2]'], ['char[]', '"hi"'], ['boolean[]', '[true, false]'], ['short[]', '[1]'], ['double[]', '[0.5]'], ['float[]', '[2.5]']]) t.ok('java ' + k, !!find(r.tree, (x) => x.type === k && x.value === v));
    t.ok('java TC_CLASS', !!find(r.tree, (x) => x.type === 'class' && x.value === 'java.lang.String'));
    t.ok('java HashMap annotation keys', ['k', 'v', 'list', 'date', 'cls'].every((s) => !!find(r.tree, (x) => x.type === 'string' && x.value === s)));
  }
  {
    const r = J.parseJavaSerialization(hexBytes(FIX.java.nested));
    t.eq('java nested stream embedded', r.embedded.length, 1);
    t.eq('java nested hint', r.embedded[0].hint, 'java-serialization');
    const r2 = J.parseJavaSerialization(r.embedded[0].bytes);
    t.ok('java nested stream parses', !!find(r2.tree, (x) => x.type === 'string' && x.value === 'inner'));
  }
  {
    const r = J.parseJavaSerialization(hexBytes(FIX.java.reset));
    t.ok('java TC_RESET', !!find(r.tree, (x) => x.type === 'reset'));
    t.eq('java handle reused after reset', r.tree.children[2].note, 'handle 0x7e0000');
    t.ok('java URLDNS indicator with resolved host', r.findings.some((f) => /hashCode -1/.test(f.title) && /dns\.example\.test/.test(f.detail)));
  }
  {
    const b = hexBytes(FIX.java.person).slice(0, 300);
    const r = J.parseJavaSerialization(b);
    t.ok('java truncated partial tree', r.tree.children.length > 0);
    t.ok('java truncated precise error', r.warnings.some((w) => w.startsWith('Truncated at offset 297 while reading double field')));
    const bad = J.parseJavaSerialization(hexBytes('aced0005ff'));
    t.ok('java bad tag error', bad.warnings.some((w) => /Unexpected byte 0xff .* at offset 4/.test(w)));
    const nm = J.parseJavaSerialization(enc('hello'));
    t.ok('java bad magic', !nm.ok && /expected magic/.test(nm.warnings[0]));
  }
  {
    // hand-built: TC_CLASSDESC for a Commons Collections transformer (identification only)
    const name = 'org.apache.commons.collections.functors.InvokerTransformer';
    const hex = 'aced0005' + '72' + name.length.toString(16).padStart(4, '0') + Buffer.from(name).toString('hex') + '87a8ef7493b4fa3c' + '02' + '0000' + '78' + '70';
    const r = J.parseJavaSerialization(hexBytes(hex));
    t.ok('java gadget class flagged', r.findings.some((f) => f.severity === 'high' && f.title.includes(name)));
    t.eq('java detect', J.VIEWERS[0].detect(hexBytes(hex)), 0.99);
    const { cand } = T.bestCandidate(J.VIEWERS[0], Buffer.from(hexBytes(FIX.java.person)).toString('base64'));
    t.eq('java base64 unwrap', cand && cand.layers.join('>'), 'base64');
  }

  // ---------------- pickle ----------------
  const normArg = (a) => {
    if (a === undefined) return null;
    if (typeof a === 'boolean') return { bool: a };
    if (typeof a === 'number' || typeof a === 'bigint') return String(a);
    if (a instanceof Uint8Array) return { b: Buffer.from(a).toString('hex') };
    if (a && typeof a === 'object' && 'float' in a) return { f: a.float };
    return a;
  };
  let pTotal = 0, pBad = 0;
  for (const f of FIX.pickle) {
    const d = P.disassemblePickle(hexBytes(f.hex));
    t.ok('pickle ' + f.name + ' no error', !d.error, d.error);
    t.eq('pickle ' + f.name + ' opcode count', d.ops.length, f.ops.length);
    for (let i = 0; i < f.ops.length; i++) {
      pTotal++;
      const r = f.ops[i], o = d.ops[i];
      let same = o && r[0] === o.name && r[2] === o.pos;
      if (same) {
        const oa = normArg(o.arg);
        if (r[1] && r[1].f !== undefined) same = oa && (Number(r[1].f) === oa.f || (r[1].f === 'nan' && Number.isNaN(oa.f)) || (r[1].f === 'inf' && oa.f === Infinity));
        else same = JSON.stringify(r[1]) === JSON.stringify(oa);
      }
      if (!same) pBad++;
    }
  }
  t.eq('pickle opcodes identical to pickletools.genops (' + pTotal + ')', pBad, 0);
  {
    for (const n of ['evil-p0', 'evil-p2', 'evil-p4']) {
      const r = P.parsePickle(hexBytes(FIX.pickle.find((x) => x.name === n).hex));
      t.ok('pickle ' + n + ' dangerous call found', r.findings.some((f) => f.severity === 'high' && /system/.test(f.title)));
      t.ok('pickle ' + n + ' call text', !!find(r.tree, (x) => x.type === 'call' && /^(posix|os|nt)\.system\('echo hello'\)$/.test(x.value)));
      t.eq('pickle ' + n + ' summary first', r.tree.children[0].key, 'imports and calls this pickle would make');
    }
    const r4 = P.parsePickle(hexBytes(FIX.pickle.find((x) => x.name === 'data-p4').hex));
    t.ok('pickle p4 NEWOBJ_EX call', !!find(r4.tree, (x) => x.type === 'call' && x.value === "__main__.KW.__new__(__main__.KW, 1, {'k': 2})"));
    t.ok('pickle p4 BUILD state', !!find(r4.tree, (x) => x.type === 'call' && /__main__\.Point\.__new__\(__main__\.Point\)\.__setstate__\(\{'x': 1, 'y': \[1\.5, -2, 'z'\]\}\)/.test(x.value)));
    t.ok('pickle p4 imports', ['collections.OrderedDict', 'datetime.datetime', 'decimal.Decimal'].every((s) => !!find(r4.tree, (x) => x.type === 'import' && x.key === s)));
    t.eq('pickle p4 format', r4.format, 'Python pickle (protocol 4)');
    const hand = P.parsePickle(hexBytes(FIX.pickle.find((x) => x.name === 'inst-obj').hex));
    t.ok('pickle INST call', !!find(hand.tree, (x) => x.type === 'call' && x.value === '__main__.Point()'));
    t.ok('pickle OBJ call flagged', hand.findings.some((f) => f.title === 'Call to os.system'));
    t.ok('pickle persistent id', !!find(hand.tree, (x) => x.type === 'call' && x.value === "persistent_load('abc')"));
    const full = hexBytes(FIX.pickle.find((x) => x.name === 'data-p2').hex);
    const tr = P.parsePickle(full.slice(0, 200));
    t.ok('pickle truncated partial listing', tr.ok && tr.tree.children.find((c) => c.key === 'opcodes').children.length > 10);
    t.ok('pickle truncated error', tr.warnings.some((w) => /Truncated at offset \d+|without a STOP/.test(w)));
    const unk = P.disassemblePickle(hexBytes('8004ff2e'));
    t.eq('pickle unknown opcode error', unk.error, 'Unknown opcode 0xff ("ÿ") at offset 2');
    t.ok('pickle detect p4', P.VIEWERS[0].detect(full) >= 0.95 || P.VIEWERS[0].detect(hexBytes(FIX.pickle.find((x) => x.name === 'data-p4').hex)) >= 0.95);
    t.ok('pickle detect p0', P.VIEWERS[0].detect(hexBytes(FIX.pickle.find((x) => x.name === 'evil-p0').hex)) >= 0.7);
    t.eq('pickle detect rejects text', P.VIEWERS[0].detect(enc('hello world')), 0);
    const txt = await P.OPS[0].func(FIX.pickle.find((x) => x.name === 'evil-p2').hex);
    t.has('pickle op report', txt, 'Pickle Disassembler\n====');
  }

  // ---------------- PHP ----------------
  const php = (s) => H.parsePhpSerialized(enc(s));
  {
    const r = php('a:2:{i:0;s:1:"a";i:1;O:8:"stdClass":1:{s:3:"foo";s:3:"bar";}}');
    t.ok('php array ok', r.ok);
    t.eq('php nested property', find(r.tree, (x) => x.key === 'foo').value, 'bar');
    t.eq('php object class', find(r.tree, (x) => x.type === 'object').value, 'stdClass');
    t.eq('php raw range of property', find(r.tree, (x) => x.key === 'foo').raw.offset, 'a:2:{i:0;s:1:"a";i:1;O:8:"stdClass":1:{'.length);
    const m = php('O:4:"Test":3:{s:3:"pub";i:1;s:6:"\0*\0pro";i:2;s:9:"\0Test\0pri";i:3;}');
    t.ok('php protected demangled', !!find(m.tree, (x) => x.key === 'pro' && /^protected/.test(x.note)));
    t.ok('php private demangled', !!find(m.tree, (x) => x.key === 'pri' && /^private \(declared in Test\)/.test(x.note)));
    const R1 = php('a:2:{i:0;a:1:{i:0;s:1:"x";}i:1;R:2;}');
    t.ok('php R reference resolved', /-> slot 2: array/.test(find(R1.tree, (x) => x.type === 'reference (&)').note));
    const r2 = php('O:8:"stdClass":2:{s:1:"a";O:8:"stdClass":0:{}s:1:"b";r:2;}');
    t.ok('php r reference resolved', /-> slot 2: object stdClass/.test(find(r2.tree, (x) => x.type === 'object reference').note));
    const c = php('C:11:"ArrayObject":21:{x:i:0;a:0:{};m:a:0:{}}');
    t.ok('php C payload decoded', ['flags (x)', 'storage', 'members (m)'].every((k) => !!find(c.tree, (x) => x.key === k)));
    const e = php('a:4:{i:0;E:11:"Suit:Hearts";i:1;d:INF;i:2;S:3:"\\61bc";i:3;N;}');
    t.ok('php enum', !!find(e.tree, (x) => x.type === 'enum' && x.value === 'Suit:Hearts'));
    t.ok('php S escaped string', !!find(e.tree, (x) => x.type === 'escaped string' && x.value === 'abc'));
    t.ok('php float INF', !!find(e.tree, (x) => x.type === 'float' && x.value === 'INF'));
    const g = php('O:32:"Monolog\\Handler\\SyslogUdpHandler":1:{s:6:"socket";s:20:"phar://evil.phar/x/y";}');
    t.ok('php gadget flagged', g.findings.some((f) => f.severity === 'high' && /SyslogUdpHandler/.test(f.title)));
    t.ok('php phar wrapper flagged', g.findings.some((f) => /stream wrapper/.test(f.title)));
    const s = php('user|s:5:"alice";n|i:3;');
    t.ok('php session format', /session/.test(s.format) && s.tree.children.length === 2);
    const bad = php('a:2:{i:0;s:5:"abc";}');
    t.ok('php length mismatch precise', bad.warnings.some((w) => w === 'Declared string length 5 does not match the data (closing quote found after 3 bytes) at offset 19.'));
    const tr = php('a:3:{i:0;i:1;');
    t.ok('php truncated partial', !!find(tr.tree, (x) => x.type === 'int' && x.value === '1'));
    t.ok('php truncated error', tr.warnings.some((w) => /Unexpected end of input, expected a value at offset 13/.test(w)));
    t.eq('php utf8 string', php('s:10:"zażółć";').tree.value, 'zażółć');
    t.ok('php detect', H.VIEWERS[0].detect(null, 'a:1:{i:0;i:1;}') >= 0.9);
    const txt = await H.OPS[0].func('a:1:{s:1:"k";s:1:"v";}');
    t.has('php op report', txt, 'k <string>: v');
  }

  // ---------------- Ruby ----------------
  {
    let total = 0, matched = 0;
    const expectedMissing = { scalars: ['/20=1.0e+100'], strings: ['/8=shared'], userdef: ['/@s=payload'], usermarshal: ['/@a=1'] };
    for (const f of FIX.ruby) {
      const r = R.parseRubyMarshal(hexBytes(f.hex));
      t.ok('ruby ' + f.name + ' ok', r.ok && !r.warnings.length, r.warnings.join('|'));
      const leaves = new Set();
      (function w(n, path) {
        if (n.type === 'ivars') { for (const c of n.children) w(c, path + '/' + c.key); return; }
        if (n.value !== undefined && !/^(Array|Hash|Object|Struct|Data|user|Class|Module)/.test(n.type)) leaves.add(path + '=' + n.value);
        for (const c of n.children || []) if (c.type === 'ivars') { if (!['String', 'Regexp'].includes(n.type)) w(c, path); } else w(c, path + '/' + c.key);
      })(r.tree, '');
      const miss = f.leaves.filter((l) => !leaves.has(l));
      total += f.leaves.length; matched += f.leaves.length - miss.length;
      t.eq('ruby ' + f.name + ' leaves match Ruby objects', miss, expectedMissing[f.name] || []);
    }
    t.eq('ruby leaves matched', matched, total - 4);
    const sc = R.parseRubyMarshal(hexBytes(FIX.ruby.find((x) => x.name === 'scalars').hex));
    t.ok('ruby float stored text', !!find(sc.tree, (x) => x.key === '20' && x.value === '1e100'));
    const st = R.parseRubyMarshal(hexBytes(FIX.ruby.find((x) => x.name === 'strings').hex));
    t.ok('ruby object link resolved', /-> object #\d+: String "shared"/.test(find(st.tree, (x) => x.key === '8').note));
    t.ok('ruby symlink', find(st.tree, (x) => x.key === '6').type === 'symlink');
    t.ok('ruby binary string as hex', find(st.tree, (x) => x.key === '3').value === '62696eff00');
    const gem = R.parseRubyMarshal(hexBytes(FIX.gemreq));
    t.ok('ruby gadget class flagged', gem.findings.some((f) => f.severity === 'high' && f.title.endsWith('Gem::Requirement')));
    const tr = R.parseRubyMarshal(hexBytes(FIX.ruby.find((x) => x.name === 'strings').hex.slice(0, 60)));
    t.ok('ruby truncated partial', !!find(tr.tree, (x) => x.value === 'ascii'));
    t.ok('ruby truncated error', tr.warnings.some((w) => /^string length 10 runs past the end of input \(3 bytes left\) at offset 27/.test(w)));
    t.eq('ruby detect', R.VIEWERS[0].detect(hexBytes(FIX.gemreq)), 0.95);
    t.ok('ruby rejects non-marshal', !R.parseRubyMarshal(enc('xx')).ok);
    const txt = await R.OPS[0].func(FIX.gemreq);
    t.has('ruby op report', txt, 'Ruby Marshal Viewer\n====');
  }

  // ---- QA round: NRBF plausibility, boolean ok, pickle reconstructed value ----
  {
    const REG = await import('../../src/lib/viewers/registry.js');
    const N = await import('../../src/lib/viewers/nrbf.js');
    const nv = N.VIEWERS.find((v) => v.id === 'nrbf');
    const zeros = new Uint8Array(1 << 20);
    t.eq('qa nrbf zeros not detected', nv.detect(zeros, null), 0);
    t.ok('qa nrbf zeros not plausible', !REG.parseSucceeded(await nv.parse(zeros, null, {})));
    t.ok('qa nrbf 1MB of "0" text not claimed', !(await REG.detectAll('0'.repeat(1 << 20))).some((r) => r.viewer.id === 'nrbf' && r.parsed !== false));
    t.ok('qa nrbf real stream plausible', REG.parseSucceeded(await REG.parseWith('nrbf', '0001000000ffffffff01000000000000000601000000036162630b')));
    const pr = H.VIEWERS ? await H.VIEWERS[0].parse(enc('a:2:{s:1:"a";'), 'a:2:{s:1:"a";', {}) : null;
    if (pr) t.eq('qa php ok is boolean', typeof pr.ok, 'boolean');
    const pk = P.parsePickle(hexBytes('80027d710028580100000078710163706f7369780a73797374656d0a710258020000006964710385710452710558010000006171065d7107284b014b02655801000000627108680758020000006f64710963636f6c6c656374696f6e730a4f726465726564446963740a710a2952710b58010000006b710c4b0173752e'));
    const rv = pk.tree.children.find((c) => c.key === 'reconstructed value');
    t.ok('qa pickle reconstructed value present', rv && rv.type === 'dict');
    const x = rv && rv.children.find((c) => c.key === 'x');
    t.ok('qa pickle reconstructed call not executed', x && x.type === 'call' && x.value === "posix.system('id')" && x.flag === 'high');
    t.ok('qa pickle reconstructed memo reference', rv && rv.children.some((c) => c.key === 'b' && c.type === 'reference'));
    const od = rv && rv.children.find((c) => c.key === 'od');
    t.ok('qa pickle reconstructed setitems on call', od && od.children.some((c) => c.key === 'set items' && c.children[0].key === 'k'));
  }
}
