// Core: unwrap, registry, text format viewers and the JWT viewer.
// YAML / TOML / CSV expectations were produced by PyYAML safe_load_all, Python tomllib
// and Python csv (scratch core/gen.py); strict JSON is compared with JSON.parse.
const FIX = {"yaml": [["a: 1\nb: two\nc: [1, 2, 3]\nd:\n  e: true\n  f: null\n", [{"a": 1, "b": "two", "c": [1, 2, 3], "d": {"e": true, "f": null}}]], ["- x\n- y: 1\n  z: 2\n- - nested\n  - list\n", [["x", {"y": 1, "z": 2}, ["nested", "list"]]]], ["text: |\n  line1\n  line2\nfold: >-\n  a\n  b\nq: 'it''s'\ndq: \"tab\\tx\"\n", [{"text": "line1\nline2\n", "fold": "a b", "q": "it's", "dq": "tab\tx"}]], ["base: &b\n  k: v\nother: *b\n", [{"base": {"k": "v"}, "other": {"k": "v"}}]], ["---\nx: 1\n---\ny: 2\n", [{"x": 1}, {"y": 2}]], ["k: 0x1F\nf: 1.5\nn: ~\nt: 2026-12-09\ns: hello world  # comment\n", [{"k": 31, "f": 1.5, "n": null, "t": "DT", "s": "hello world"}]], ["list:\n- a\n- b\nmap: {p: 1, q: two}\n", [{"list": ["a", "b"], "map": {"p": 1, "q": "two"}}]]], "toml": [["title = \"x\"\n[owner]\nname = \"Tom\"\ndob = 1979-05-27T07:32:00-08:00\n[database]\nports = [8000, 8001]\nenabled = true\n[[fruit]]\nname = \"apple\"\n[[fruit]]\nname = \"banana\"\n", {"title": "x", "owner": {"name": "Tom", "dob": "DT"}, "database": {"ports": [8000, 8001], "enabled": true}, "fruit": [{"name": "apple"}, {"name": "banana"}]}], ["a.b.c = 1\n\"quoted key\" = 'lit'\nhex = 0xDEAD_BEEF\nflt = 6.626e-34\nml = \"\"\"\nline1\nline2\"\"\"\ninl = { x = 1, y = \"z\" }\n", {"a": {"b": {"c": 1}}, "quoted key": "lit", "hex": 3735928559, "flt": 6.626e-34, "ml": "line1\nline2", "inl": {"x": 1, "y": "z"}}]], "csv": [["name,age,city\nalice,30,\"New York, NY\"\nbob,25,\"say \"\"hi\"\"\"\n", [["name", "age", "city"], ["alice", "30", "New York, NY"], ["bob", "25", "say \"hi\""]]], ["a\tb\n1\t2\n3\t4\n", [["a", "b"], ["1", "2"], ["3", "4"]]]], "json": [["{\"a\":[1,2,{\"b\":null}],\"c\":\"\\u00e9\\n\",\"d\":-1.5e3,\"e\":true}", "{'a': [1, 2, {'b': None}], 'c': '\u00e9\\n', 'd': -1500.0, 'e': True}"], ["[1,\"x\",[],{}]", "[1, 'x', [], {}]"], ["{\"n\":12345678901234567890}", "{'n': 12345678901234567890}"]]};

function num(t, v) {
  if (/^[-+]?0x/i.test(v)) return parseInt(v.replace(/_/g, ''), 16);
  if (/^[-+]?0o/i.test(v)) return parseInt(v.replace(/^([-+]?)0o/i, '$1').replace(/_/g, ''), 8);
  return Number(v.replace(/_/g, ''));
}
function plain(n, anchors = {}) {
  const m = /anchor &(\S+)/.exec(n.note || '');
  let v;
  switch (n.type) {
    case 'mapping': case 'object': case 'table': case 'root': { v = {}; for (const c of n.children || []) v[c.key] = plain(c, anchors); break; }
    case 'sequence': case 'array': case 'array of tables': v = (n.children || []).map((c) => plain(c, anchors)); break;
    case 'alias': v = anchors[n.value.slice(1)]; break;
    case 'integer': case 'number': v = num(n.type, n.value); break;
    case 'float': v = Number(n.value); break;
    case 'boolean': v = /^(true|yes|on)$/i.test(n.value); break;
    case 'null': v = null; break;
    case 'timestamp': case 'datetime': v = 'DT'; break;
    default: v = n.value;
  }
  if (m) anchors[m[1]] = v;
  return v;
}

export async function run(t) {
  const U = await import('../../src/lib/viewers/unwrap.js');
  const R = await import('../../src/lib/viewers/registry.js');
  const TF = await import('../../src/lib/viewers/textFormats.js');
  const JV = await import('../../src/lib/viewers/jwtViewer.js');
  const v = (id) => TF.VIEWERS.find((x) => x.id === id);

  // unwrap: base64 -> gzip -> text, hex, URL-encoding, PEM, data URL
  const { gzipSync } = await import('zlib');
  const gz = Buffer.from(gzipSync(Buffer.from('{"hello":"world"}'))).toString('base64');
  const u1 = U.unwrap(gz);
  t.ok('unwrap base64+gzip', u1.some((c) => c.text === '{"hello":"world"}' && c.layers.join('>') === 'base64>gzip'));
  t.ok('unwrap hex', U.unwrap('48 65 6c 6c 6f 21').some((c) => c.text === 'Hello!' && c.layers[0] === 'hex'));
  t.ok('unwrap url', U.unwrap('a%3D1%26b%3D2').some((c) => c.text === 'a=1&b=2'));
  t.ok('unwrap data url', U.unwrap('data:text/plain;base64,SGk=').some((c) => c.text === 'Hi'));
  t.ok('unwrap pem', U.unwrap('-----BEGIN X-----\nAAEC\n-----END X-----').some((c) => c.bytes.length === 3 && /PEM X/.test(c.layers[0])));
  const det = await R.detectAll(gz);
  t.eq('detect gzipped json', det[0] && det[0].viewer.id, 'json');
  t.eq('registry load errors', R.loadErrors(), []);
  const ids = (await R.listViewers()).map((x) => x.id);
  for (const id of ['json', 'xml', 'yaml', 'toml', 'ini', 'csv', 'url', 'form-urlencoded', 'cookie', 'http', 'mime', 'multipart', 'jwt', 'jwe', 'java-serialization', 'pickle', 'nrbf', 'viewstate', 'ntlm', 'kerberos', 'x509', 'asn1', 'ssh-key', 'openpgp', 'cbor', 'protobuf'])
    t.ok('registry has ' + id, ids.includes(id));

  // JSON vs JSON.parse
  for (const s of FIX.json.map((x) => x[0]).slice(0, 2)) {
    const r = await v('json').parse(new TextEncoder().encode(s), s);
    t.eq('json value ' + s.slice(0, 20), JSON.stringify(plain(r.tree)), JSON.stringify(JSON.parse(s)));
  }
  const big = await v('json').parse(null, FIX.json[2][0]);
  t.eq('json big int kept exact (python: ' + FIX.json[2][1] + ')', big.tree.children[0].value, '12345678901234567890');
  t.has('json big int note', big.tree.children[0].note, '2^53');
  const tol = await v('json').parse(null, "{a: 1, 'b': [1,2,], /*x*/ c: NaN}");
  t.ok('json tolerant parse', tol.ok && tol.warnings.length >= 4);
  const bad = await v('json').parse(null, '{"a": [1, 2');
  t.ok('json error reported', !bad.ok && /at offset 11/.test(bad.warnings[0]), bad.warnings[0]);
  const nd = await v('json').parse(null, '{"a":1}\n{"a":2}\n');
  t.eq('ndjson docs', nd.tree.children.length, 2);
  // byte ranges
  const s2 = '{"k":"vé","n":5}';
  const r2 = await v('json').parse(new TextEncoder().encode(s2), s2);
  t.eq('json byte range after multibyte', r2.tree.children[1].raw, { offset: 15, length: 1 });

  // YAML vs PyYAML
  for (const [s, want] of FIX.yaml) {
    const r = await v('yaml').parse(null, s);
    const docs = r.tree.key === 'document' ? [r.tree] : r.tree.children;
    t.eq('yaml ' + JSON.stringify(s.slice(0, 24)), JSON.stringify(docs.map((d) => plain(d))), JSON.stringify(want));
  }
  const unsafe = await v('yaml').parse(null, 'x: !!python/object/apply:os.system ["id"]\n');
  t.ok('yaml unsafe tag finding', unsafe.findings.some((f) => f.severity === 'high'));

  // TOML vs tomllib
  for (const [s, want] of FIX.toml) {
    const r = await v('toml').parse(null, s);
    t.eq('toml ' + JSON.stringify(s.slice(0, 20)), JSON.stringify(plain(r.tree)), JSON.stringify(want));
  }
  // CSV vs python csv
  for (const [s, want] of FIX.csv) {
    const r = await v('csv').parse(null, s);
    t.eq('csv ' + JSON.stringify(s.slice(0, 16)), JSON.stringify(r.tree.children.map((row) => row.children.map((c) => c.value))), JSON.stringify(want));
  }

  // XML
  const xr = await v('xml').parse(null, '<?xml version="1.0"?><!DOCTYPE a [<!ENTITY e SYSTEM "file:///x">]><a x="1&amp;2"><b>t</b><![CDATA[<c>]]><d/></a>');
  t.ok('xml xxe finding', xr.findings.some((f) => f.severity === 'high' && /External entity/.test(f.title)));
  const xa = xr.tree.children.find((c) => c.key === 'a');
  t.eq('xml attr decoded', xa.children[0].value, '1&2');
  t.eq('xml cdata', xa.children[2].value, '<c>');
  const xb = await v('xml').parse(null, '<a><b></a>');
  t.ok('xml unclosed warning', xb.warnings.some((w) => /<b> opened at offset 3 is not closed/.test(w)));

  // URL / cookie / HTTP / form / INI / MIME
  const ur = await v('url').parse(null, 'https://u:p@h.example:8080/a%20b?x=1&x=2#f');
  t.ok('url creds high', ur.findings.some((f) => f.severity === 'high'));
  t.eq('url path decoded', ur.tree.children.find((c) => c.key === 'path').value, '/a b');
  const ck = await v('cookie').parse(null, 'Set-Cookie: __Host-s=1; Path=/x; Secure');
  t.ok('cookie __Host- rule', ck.findings.some((f) => /__Host-/.test(f.title)));
  const hr = await v('http').parse(null, 'GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Bearer eyJhbGciOiJub25lIn0.eyJhIjoxfQ.\r\n\r\n');
  t.ok('http bearer embedded', hr.embedded.some((e) => e.hint === 'jwt'));
  const fr = await v('form-urlencoded').parse(null, 'a=%41+b&c=');
  t.eq('form decode', fr.tree.children[0].value, 'A b');
  const ir = await v('ini').parse(null, '[s]\nk = v\n');
  t.eq('ini', ir.tree.children[0].children[0].value, 'v');
  const mr = await v('multipart').parse(null, '--B\r\nContent-Disposition: form-data; name="f"; filename="a.txt"\r\n\r\nhello\r\n--B--\r\n');
  t.ok('multipart part', mr.ok && JSON.stringify(mr.tree).includes('hello'));

  // JWT (jwt.io sample; HS256 key "your-256-bit-secret" verified by pyjwt)
  const tok = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
  const jr = await JV.VIEWERS[0].parse(null, tok, { key: 'your-256-bit-secret', now: 1765300000 });
  t.has('jwt verifies', JSON.stringify(jr.summary), '"YES"');
  t.ok('jwt missing exp finding', jr.findings.some((f) => f.title === 'No exp claim'));
  t.eq('jwt header range', jr.tree.children[0].raw, { offset: 0, length: 36 });
  t.eq('jwt signature range', jr.tree.children[2].raw, { offset: tok.lastIndexOf('.') + 1, length: 43 });
  const jw = await JV.VIEWERS[0].parse(null, tok, { key: 'wrong' });
  t.ok('jwt wrong key flagged', jw.findings.some((f) => /does not verify/.test(f.title)));
  const none = await JV.VIEWERS[0].parse(null, 'eyJhbGciOiJub25lIn0.eyJleHAiOjEsImlhdCI6MH0.');
  t.ok('jwt unsigned + expired', none.findings.some((f) => f.title === 'Unsigned token') && none.findings.some((f) => f.title === 'Token expired'));
  const tp = JV.jwkThumbprint({ kty: 'RSA', e: 'AQAB', n: '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw' });
  t.eq('jwk thumbprint RFC 7638 3.1', tp.sha256, 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs');
  const js = await JV.VIEWERS[0].parse(null, JSON.stringify({ payload: 'eyJhIjoxfQ', signatures: [{ protected: 'eyJhbGciOiJFUzI1NiJ9', signature: 'AAAA' }] }));
  t.ok('jws general json', /general JSON/.test(js.format) && js.findings.some((f) => /length does not match/.test(f.title)));

  // text op never throws
  for (const op of [...TF.OPS, ...JV.OPS]) {
    const out = await op.func('\u0000\u0001garbage{[<');
    t.ok('op ' + op.id + ' returns string', typeof out === 'string');
  }
}
