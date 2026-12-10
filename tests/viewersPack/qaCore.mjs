// Regression cases for the QA round on the core layer (unwrap, registry, text formats).
// Item ids follow the QA report (B1, M3, M9, M10, M11, M12, M13, M15, m1-m4, m19).
import { gzipSync } from 'zlib';

export async function run(t) {
  const R = await import('../../src/lib/viewers/registry.js');
  const T = await import('../../src/lib/viewers/tree.js');
  const TF = await import('../../src/lib/viewers/textFormats.js');
  const C = await import('../../src/lib/viewers/common.js');
  const v = (id) => TF.VIEWERS.find((x) => x.id === id);
  const has = (res, re) => res.findings.some((f) => re.test(f.title + ' ' + f.detail));

  // B1 decompression bomb: base64(gzip(gzip(200 MB zeros))) is under 1 KB
  const bomb = Buffer.from(gzipSync(gzipSync(Buffer.alloc(200 << 20)))).toString('base64');
  t.ok('B1 bomb input small', bomb.length < 2000, String(bomb.length));
  let t0 = Date.now();
  const rows = await R.detectAll(bomb);
  const ms = Date.now() - t0;
  t.ok('B1 bomb detect fast', ms < 8000, ms + ' ms');
  t.ok('B1 bomb note', rows.notes.some((n) => /decompression limit reached \(\d+(\.\d)? MB, ratio \d+:1\)/.test(n)), rows.notes.join(' | '));
  t.ok('B1 bomb not auto-opened', !rows.some((r) => r.recognised));
  const pr = await R.parseWith('json', bomb);
  t.ok('B1 parse finding', pr.findings.some((f) => f.severity === 'high' && f.title === 'possible decompression bomb' && /base64 -> gzip/.test(f.detail)), JSON.stringify(pr.findings[0]));
  const raised = C.inflateLimited(new Uint8Array(gzipSync(Buffer.alloc(20 << 20))), 'gzip', C.makeBudget({ maxRatio: 1e9, maxLayerBytes: 32 << 20 }));
  t.ok('B1 raised limits decode fully', !raised.limited && raised.bytes.length === 20 << 20);
  const capped = C.inflateLimited(new Uint8Array(gzipSync(Buffer.alloc(20 << 20))), 'gzip', C.makeBudget({ maxLayerBytes: 1 << 20 }));
  t.ok('B1 layer cap', capped.limited && capped.bytes.length === 1 << 20);

  // M3 single auth header lines
  for (const [h, hint] of [['Authorization: NTLM TlRMTVNTUAABAAAAB4IIogAAAAAAAAAAAAAAAAAAAAAKAGFKAAAADw==', 'ntlm'], ['Authorization: Negotiate YIIBhwYGKwYBBQUCoIIBezCCAXeg', 'spnego'], ['Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.c2ln', 'jwt']]) {
    const d = await R.detectAll(h);
    t.eq('M3 ' + hint + ' header top', d[0] && d[0].viewer.id, 'http-header');
    t.ok('M3 ' + hint + ' header embedded', d[0].result.embedded.some((e) => e.hint === hint), JSON.stringify(d[0].result.embedded));
  }
  const dg = await R.parseWith('http-header', 'WWW-Authenticate: Digest realm="r", nonce="n", qop="auth"');
  t.ok('M3 digest params', JSON.stringify(dg.tree).includes('"realm"') && has(dg, /MD5/));
  const basic = await R.parseWith('http-header', 'Authorization: Basic dXNlcjpwYXNz');
  t.ok('M3 basic decoded', has(basic, /Basic credentials/));
  const yl = await R.detectAll('<<: *x\na: &x 1\nb: [*x]\n');
  t.ok('M3/M10 HTTP needs a start line', !yl.some((r) => r.viewer.id === 'http'));

  // M9 INI with a stray line
  const ini = await R.detectAll('; c\n[sec]\nkey=val\nkey=dup\n[sec]\nother = 1\nnokey\n');
  t.eq('M9 ini detected', ini[0] && ini[0].viewer.id, 'ini');

  // M10 YAML aliases in flow collections, merge keys, alias bomb
  const ya = await v('yaml').parse(null, 'a: &x 1\nb: [*x, *x]\nc: {k: *x}\n<<: *x\n');
  const b = ya.tree.children.find((c) => c.key === 'b');
  t.ok('M10 flow aliases', b.children.every((c) => c.type === 'alias'));
  t.ok('M10 merge key', ya.tree.children.some((c) => c.key === '<<' && c.type === 'alias'));
  let bombY = 'a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]\n';
  for (const [p, q] of [['b', 'a'], ['c', 'b'], ['d', 'c'], ['e', 'd'], ['f', 'e'], ['g', 'f'], ['h', 'g'], ['i', 'h']]) bombY += p + ': &' + p + ' [' + Array(9).fill('*' + q).join(',') + ']\n';
  const yb = await v('yaml').parse(null, bombY);
  t.ok('M10 alias bomb high', yb.findings.some((f) => f.severity === 'high' && /Alias expansion/.test(f.title)), JSON.stringify(yb.findings));

  // M11 XML: original text nodes, entity references as nodes, expansion estimate
  const xs = '<r> a <b>x</b> c&e;</r>';
  const xr = await v('xml').parse(null, '<!DOCTYPE r [<!ENTITY e "E">]>' + xs);
  const r = xr.tree.children.find((c) => c.key === 'r');
  t.eq('M11 text nodes as written', r.children.filter((c) => c.type === 'text').map((c) => c.value), [' a ', ' c']);
  t.ok('M11 entity reference node', r.children.some((c) => c.type === 'entity reference' && c.value === 'e'));
  t.eq('M11 canonical text is the input', xr.text, '<!DOCTYPE r [<!ENTITY e "E">]>' + xs);
  let lol = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">';
  for (let k = 1; k <= 9; k++) lol += '<!ENTITY lol' + k + ' "' + Array(10).fill('&lol' + (k === 1 ? '' : k - 1) + ';').join('') + '">';
  lol += ']><lolz>&lol9;</lolz>';
  const lr = await v('xml').parse(null, lol);
  t.ok('M11 billion laughs high with factor', lr.findings.some((f) => f.severity === 'high' && /Entity expansion bomb/.test(f.title) && /factor/.test(f.detail)));

  // M12 exact projection
  const pj = await v('json').parse(null, '{"a":{},"b":[],"c":{"0":1,"1":2},"d":1.50,"e":12345678901234567890}');
  t.eq('M12 projectJson exact', T.projectJson(pj.tree, 0), '{"a":{},"b":[],"c":{"0":1,"1":2},"d":1.50,"e":12345678901234567890}');
  const pv = T.projectValue(pj.tree);
  t.ok('M12 projectValue kinds', JSON.stringify(pv.a) === '{}' && Array.isArray(pv.b) && !Array.isArray(pv.c) && pv.c['1'] === 2);
  t.eq('M12 projectValue lexemes', [pv.d, pv.e], [{ $number: '1.50' }, { $number: '12345678901234567890' }]);

  // M13 deep nesting
  const deep = '['.repeat(10000) + ']'.repeat(10000);
  const dr = await v('json').parse(null, deep);
  t.ok('M13 deep JSON ok', dr.ok && has(dr, /nesting limit reached/) && !has(dr, /Invalid JSON/), JSON.stringify(dr.findings));
  t.ok('M13 nesting finding low', dr.findings.find((f) => /nesting limit/.test(f.title)).severity === 'low');

  // M15 many wrapper layers
  let w = Buffer.from('{"deep":true}');
  for (let k = 0; k < 6; k++) w = gzipSync(w);
  const g6 = await R.detectAll(w.toString('base64'));
  t.eq('M15 base64 + 6 gzip -> json', g6[0] && g6[0].viewer.id, 'json');
  let s20 = 'hello';
  for (let k = 0; k < 20; k++) s20 = Buffer.from(s20).toString('base64');
  const r20 = await R.detectAll(s20);
  t.ok('M15 layer limit note', r20.notes.some((n) => /wrapper layer limit reached \(16 layers\)/.test(n)), r20.notes.join(' | '));

  // m1 / m2 YAML tags and integers
  const tg = await v('yaml').parse(null, 'a: !!binary aGVsbG8=\nb: !!python/object/apply:os.system ["id"]\n');
  t.eq('m1 only language tags high', tg.findings.filter((f) => f.severity === 'high').length, 1);
  const yi = await v('yaml').parse(null, 'a: 012\nb: 0o17\nc: 0x1F\n');
  t.ok('m2 octal notes', /YAML 1.1 octal 10/.test(yi.tree.children[0].note) && /octal = 15/.test(yi.tree.children[1].note) && /hex = 31/.test(yi.tree.children[2].note));

  // m3 JSON oddities
  const sj = await v('json').parse(null, '﻿{"a":"\\ud800","b":"\\u0000x","c":1e400}');
  t.ok('m3 bom warning', sj.warnings.some((x) => /Byte order mark/.test(x)));
  t.ok('m3 surrogate/NUL/overflow', ['lone surrogate', 'NUL', 'overflows'].every((k) => sj.warnings.some((x) => x.includes(k))), JSON.stringify(sj.warnings));
  const bad = new Uint8Array([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0xfe, 0x22, 0x7d]);
  const bd = await R.detectAll(bad);
  t.eq('m3 invalid UTF-8 JSON detected', bd[0] && bd[0].viewer.id, 'json');
  t.ok('m3 invalid UTF-8 finding', bd[0].result.findings.some((f) => /Invalid UTF-8/.test(f.title) && /Byte 6/.test(f.detail)), JSON.stringify(bd[0].result.findings));

  // m4 URL
  const ub = await v('url').parse(null, 'https://example.com/%zz%E2%82?x=%');
  t.ok('m4 malformed percent', ub.warnings.filter((x) => /Malformed percent/.test(x)).length === 3);
  t.ok('m4 invalid escape kept literally', ub.tree.children.find((c) => c.key === 'path').value === '/%zz%E2%82');
  const ui = await v('url').parse(null, 'http://xn--bcher-kva.example/?flag&empty=');
  t.eq('m4 punycode shown as unicode', ui.tree.children.find((c) => c.key === 'host').children[0].value, 'bücher.example');
  const q = ui.tree.children.find((c) => c.key === 'query').children;
  t.eq('m4 flag vs empty', q.map((c) => c.type + ':' + c.note), ['flag:no "=" (flag)', 'parameter:empty value']);
  const um = await v('url').parse(null, 'http://аpple.com/');
  t.ok('m4 mixed script high', um.findings.some((f) => f.severity === 'high' && /Mixed-script/.test(f.title)));

  // m19 HTTP
  const hm = await v('http').parse(null, 'HTTP/1.1 200 OK\r\nSet-Cookie: s=1; SameSite=None\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-Trailer: 1\r\n\r\n');
  t.ok('m19 SameSite=None without Secure', has(hm, /SameSite=None without Secure/));
  t.ok('m19 chunk trailers', has(hm, /trailer/i) && JSON.stringify(hm.tree).includes('X-Trailer'));
  const hc = await v('http').parse(null, 'GET / HTTP/1.1\r\nHost: a\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n');
  t.ok('m19 duplicate Cookie', has(hc, /Multiple Cookie headers/));

  // Projection of repeated keys
  const xp = await v('xml').parse(null, '<shop><item id="1"><price>9.99</price></item><item id="2"><price>5</price><note>a</note>x<b/>y</item></shop>');
  const xv = T.projectValue(xp.tree);
  t.ok('dup XML repeated elements -> array', Array.isArray(xv.shop.item) && xv.shop.item.length === 2, JSON.stringify(xv));
  t.eq('dup XML text-only element -> string', xv.shop.item[0].price, '9.99');
  t.eq('dup XML attribute', xv.shop.item[1]['@id'], '2');
  t.eq('dup XML mixed text -> #text array', xv.shop.item[1]['#text'], ['x', 'y']);
  const prices = JSON.stringify(xv).match(/"price"/g) || [];
  t.eq('dup XML both prices present', prices.length, 2);
  t.eq('dup XML projectJson agrees', JSON.parse(T.projectJson(xp.tree, 0)).shop.item.length, 2);
  const qp = await R.parseWith('form-urlencoded', 'a=1&b=2&a=3');
  t.eq('dup query parameters -> array', T.projectValue(qp.tree).a, ['1', '3']);
  const hp = await v('http').parse(null, 'GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\nX-A: 2\r\n\r\n');
  t.eq('dup HTTP headers -> array', T.projectValue(hp.tree).headers['X-A'], ['1', '2']);
  const jd = await v('json').parse(null, '{"a":1,"b":2,"a":3}');
  t.eq('dup JSON keys kept with marker', T.projectValue(jd.tree).a, { $duplicates: [1, 3] });
  t.eq('dup JSON projectJson marker', T.projectJson(jd.tree, 0), '{"a":{"$duplicates":[1,3]},"b":2}');

  // detection time scales with raised limits; time stop is labelled
  const big = C.makeBudget({ maxTotalBytes: 2048 << 20, maxLayerBytes: 1024 << 20 });
  t.ok('time budget scales with raised limits', big.limits.maxDetectMs >= 8 * C.DEFAULT_LIMITS.maxDetectMs, String(big.limits.maxDetectMs));
  t.eq('explicit time kept', C.makeBudget({ maxTotalBytes: 2048 << 20, maxDetectMs: 1234 }).limits.maxDetectMs, 1234);
  const tr = await R.detectAll('{"a":1}', { limits: { maxDetectMs: 0 } });
  t.ok('time stop labelled', tr.timedOut && tr.notes.some((n) => /TIME limit/.test(n) && /no size limit/.test(n)), tr.notes.join(' | '));
}
