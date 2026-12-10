// Token viewers (jose.js, saml.js, tokens.js). Part of tests/viewersPack.test.mjs.
// Fixtures (gzip + base64 JSON below) were produced by reference implementations:
//  - JWE / JWKS: jwcrypto (Python) - 21 compact tokens covering dir, A128/192/256KW, A128/256GCMKW,
//    RSA-OAEP, RSA-OAEP-256, RSA1_5, ECDH-ES (P-256), ECDH-ES+A128KW (P-384), ECDH-ES+A192KW (X25519),
//    ECDH-ES+A256KW (P-521), PBES2-HS256+A128KW, PBES2-HS512+A256KW with GCM and CBC-HS content
//    encryption and zip=DEF, a general-JSON JWE with two recipients, RFC 7638 thumbprints.
//  - PASETO: the official paseto-standard/test-vectors v1-v4 (63 vectors).
//  - Fernet: cryptography.fernet; Macaroons: pymacaroons v1 binary, v2 binary, v2 JSON;
//    Django signing / Rails MessageVerifier + AES-256-GCM cookie / Express cookie-signature: built
//    with Python hashlib / hmac / AESGCM from the frameworks' documented algorithms;
//    otpauth-migration: protobuf runtime with the published MigrationPayload schema;
//    AWS SigV4: the canonical request and signature from the AWS documentation example.
//  - SAML: Response signed with signxml (RSA-SHA256, exc-c14n, enveloped) and an openssl
//    self-signed certificate; HTTP-Redirect AuthnRequest built with zlib raw DEFLATE.
import { gunzipSync } from 'zlib';

const FX = JSON.parse(gunzipSync(Buffer.from(`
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`.replace(/\s+/g, ''), 'base64')).toString('utf8'));

const J = await import('../../src/lib/viewers/jose.js');
const S = await import('../../src/lib/viewers/saml.js');
const T = await import('../../src/lib/viewers/tokens.js');

const sumv = (r, label) => (r.summary.find((x) => x.label === label) || {}).value || '';
const hasFinding = (r, re) => r.findings.some((f) => re.test(f.title));
function findNode(n, pred) { if (!n) return null; if (pred(n)) return n; for (const c of n.children || []) { const x = findNode(c, pred); if (x) return x; } return null; }

export async function run(t) {
  // ---------------- JWE ----------------
  const PT = '{"sub":"alice","n":42}';
  for (const c of FX.jwe) {
    const r = await J.parseJwe(c.token, { key: c.key });
    t.eq('jwe decrypt ' + c.alg + ' ' + c.enc, sumv(r, 'Decryption'), 'OK');
    t.ok('jwe plaintext ' + c.alg + ' ' + c.enc, r.embedded.some((e) => e.text === PT));
  }
  const g = FX.general;
  for (const k of [g.key1, g.key2]) t.eq('jwe general JSON decrypt', sumv(await J.parseJwe(g.token, { key: k }), 'Decryption'), 'OK');
  const c0 = FX.jwe.find((c) => c.alg === 'A128KW');
  const wrong = await J.parseJwe(c0.token, { key: '{"kty":"oct","k":"AAAAAAAAAAAAAAAAAAAAAA"}' });
  t.ok('jwe wrong key fails', /^failed/.test(sumv(wrong, 'Decryption')));
  const nokey = await J.parseJwe(c0.token, {});
  t.has('jwe no key', sumv(nokey, 'Decryption'), 'not attempted');
  const ctNode = nokey.tree.children.find((n) => n.key === 'ciphertext');
  t.eq('jwe ciphertext byte range', c0.token.substr(ctNode.raw.offset, ctNode.raw.length), c0.token.split('.')[3]);
  t.has('jwe alg explained', JSON.stringify(nokey.tree), 'AES-128 key wrap');
  const rsa15 = FX.jwe.find((c) => c.alg === 'RSA1_5');
  t.ok('jwe RSA1_5 finding', hasFinding(await J.parseJwe(rsa15.token, {}), /RSA1_5/));
  const trunc = await J.parseJwe(c0.token.split('.').slice(0, 3).join('.'), { key: c0.key });
  t.ok('jwe truncated partial', trunc.tree.children.length >= 3 && trunc.warnings.some((w) => /segments|Missing/.test(w)));
  t.ok('jwe detect', J.VIEWERS[0].detect(null, c0.token) > 0.9 && J.VIEWERS[0].detect(null, 'eyJhbGciOiJIUzI1NiJ9.e30.x') === 0);
  const pb = FX.jwe.find((c) => /^PBES2/.test(c.alg));
  t.has('jwe p2c limit', sumv(await J.parseJwe(pb.token, { key: pb.key, maxIterations: 100 }), 'Decryption'), 'exceeds the iteration limit');

  // ---------------- JWKS ----------------
  const pub = await J.parseJwks(FX.jwks_pub, {});
  const pubTree = JSON.stringify(pub.tree);
  for (const [kid, tp] of Object.entries(FX.tps)) t.ok('jwks RFC 7638 thumbprint ' + kid, pubTree.includes(tp));
  t.eq('jwks public no private findings', pub.findings.filter((f) => f.severity === 'high').length, 0);
  const priv = await J.parseJwks(FX.jwks_priv, { token: 'eyJhbGciOiJIUzI1NiIsImtpZCI6InJzYTEifQ.e30.x' });
  t.ok('jwks private flagged', priv.findings.filter((f) => /Private key material/.test(f.title)).length === 3);
  t.ok('jwks alg confusion', hasFinding(priv, /does not fit/));
  const okm = await J.parseJwks(FX.jwks_pub, { token: 'eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYTEifQ.e30.x' });
  t.ok('jwks kid match', /^kid "rsa1" matches key \d/.test(sumv(okm, 'Token kid match')), sumv(okm, 'Token kid match'));
  const dup = await J.parseJwks('{"keys":[{"kty":"oct","kid":"a","k":"AAAA"},{"kty":"RSA","kid":"a","e":"Aw","n":"' + 'B'.repeat(171) + '"}]}', {});
  t.ok('jwks duplicate kid / weak rsa / exponent / short secret', hasFinding(dup, /Duplicate kid/) && hasFinding(dup, /Weak RSA/) && hasFinding(dup, /Unusual RSA exponent/) && hasFinding(dup, /Short symmetric/));
  t.eq('jwks bad json', (await J.parseJwks('{"keys":[', {})).ok, false);

  // ---------------- PASETO ----------------
  const MISUSE = new Set(['2-F-3', '3-F-4', '4-F-3', '4-F-4']); // key bound to another version/purpose: not detectable from raw key bytes
  let pv = 0;
  for (const v of FX.paseto) {
    const pubT = /\.public\./.test(v.token);
    const r = await J.parsePaseto(v.token, { key: v.key, implicit: v.ia });
    const s = sumv(r, pubT ? 'Verification' : 'Decryption');
    const success = pubT ? s === 'signature valid' : s === 'OK';
    if (MISUSE.has(v.name)) { t.ok('paseto ' + v.name + ' parses', r.ok); continue; }
    if (v.fail) t.ok('paseto ' + v.name + ' must fail', !success, s);
    else {
      t.ok('paseto ' + v.name, success, s);
      if (!pubT && success) t.ok('paseto ' + v.name + ' payload', r.embedded.some((e) => e.text === v.payload));
      pv++;
    }
  }
  t.ok('paseto positive vectors exercised', pv >= 30);
  const v43 = FX.paseto.find((v) => v.name === '4-F-3');
  const paserk = 'k4.local.' + Buffer.from(v43.key, 'hex').toString('base64url');
  t.ok('paseto PASERK version binding', /PASERK/.test(sumv(await J.parsePaseto(v43.token, { key: paserk }), 'Decryption')));
  const v4l = FX.paseto.find((v) => v.name === '4-E-1');
  const pt = await J.parsePaseto(v4l.token, {});
  const nn = findNode(pt.tree, (n) => n.key === 'nonce');
  t.eq('paseto nonce 32 bytes', nn.note, '32 bytes');
  t.ok('paseto detect', J.VIEWERS[2].detect(null, v4l.token) > 0.9);
  t.ok('paseto truncated', (await J.parsePaseto('v4.local.AAAA', {})).warnings.some((w) => /too short/.test(w)));
  t.ok('paseto bad header', (await J.parsePaseto('v9.local.AAAA', {})).warnings.length > 0);

  // ---------------- SAML ----------------
  const now = Date.parse('2026-12-09T10:01:00Z');
  const X = FX.saml.signed_xml;
  const sr = await S.parseSaml(null, X, { now });
  t.eq('saml format', sr.format, 'SAML 2.0 Response');
  t.has('saml signature location', sumv(sr, 'Signatures'), 'in Assertion');
  t.ok('saml cert extracted', sr.embedded.some((e) => e.hint === 'x509' && Buffer.from(e.bytes).toString('hex') === FX.saml.cert));
  t.ok('saml response-unsigned info', hasFinding(sr, /Response not signed/));
  t.ok('saml not expired at fixed time', !hasFinding(sr, /expired/));
  t.eq('saml subject', sumv(sr, 'Subject'), 'alice@example.test');
  t.ok('saml expired later', hasFinding(await S.parseSaml(null, X, { now: now + 3600e3 }), /Assertion expired/));
  const xn = findNode(sr.tree, (n) => n.key === 'saml:NameID');
  t.eq('saml byte range', X.substr(xn.raw.offset, xn.raw.length).slice(0, 12), '<saml:NameID');
  const attr = findNode(sr.tree, (n) => n.key === 'groups');
  t.eq('saml attribute values', attr.value, 'admins | staff');
  const unsigned = X.replace(/<ds:Signature[\s\S]*<\/ds:Signature>/, '');
  t.ok('saml unsigned', hasFinding(await S.parseSaml(null, unsigned, { now }), /Unsigned SAML response/));
  const wrapped = X.replace('<saml:Assertion ', unsigned.match(/<saml:Assertion[\s\S]*<\/saml:Assertion>/)[0].replace('alice@example.test', 'admin@example.test') + '<saml:Assertion ');
  const w = await S.parseSaml(null, wrapped, { now });
  t.ok('saml XSW duplicate id + multiple assertions', hasFinding(w, /Duplicate ID/) && hasFinding(w, /Multiple assertions/) && hasFinding(w, /Unsigned assertion/));
  const cm = await S.parseSaml(null, unsigned.replace('alice@example.test', 'alice@example.test<!---->.evil.test'), { now });
  t.ok('saml comment in NameID', hasFinding(cm, /Comment inside NameID/));
  const sha1 = await S.parseSaml(null, X.replace('xmldsig-more#rsa-sha256', 'xmldsig#rsa-sha1').replace('xmlenc#sha256', 'xmldsig#sha1').replace('2001/04/xmldsig#rsa-sha1', '2000/09/xmldsig#rsa-sha1').replace('2001/04/xmldsig#sha1', '2000/09/xmldsig#sha1'), { now });
  t.ok('saml weak algs', hasFinding(sha1, /Weak signature algorithm/) && hasFinding(sha1, /Weak digest algorithm/));
  const xslt = await S.parseSaml(null, X.replace('http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>', 'http://www.w3.org/TR/1999/REC-xslt-19991116"/></ds:Transforms>'), { now });
  t.ok('saml unexpected transform', hasFinding(xslt, /Unexpected transform/));
  const noaud = await S.parseSaml(null, X.replace(/<saml:AudienceRestriction>[\s\S]*<\/saml:AudienceRestriction>/, ''), { now });
  t.ok('saml missing audience', hasFinding(noaud, /No audience/));
  const red = await S.parseSaml(null, FX.saml.redirect, { now });
  t.eq('saml redirect format', red.format, 'SAML 2.0 AuthnRequest');
  t.eq('saml redirect binding', sumv(red, 'Binding'), 'HTTP-Redirect');
  t.ok('saml redirect weak SigAlg', hasFinding(red, /Weak redirect-binding/));
  t.ok('saml redirect xml embedded', red.embedded.some((e) => e.hint === 'saml' && /AuthnRequest/.test(e.text)));
  const tr = await S.parseSaml(null, X.slice(0, 900), { now });
  t.ok('saml truncated partial', tr.ok && tr.warnings.some((w) => /not closed/.test(w)));
  t.ok('saml detect', S.VIEWERS[0].detect(null, X) > 0.95 && S.VIEWERS[0].detect(null, FX.saml.redirect) > 0.95 && S.VIEWERS[0].detect(null, '<a/>') === 0);
  t.has('saml op via base64 POST binding', await S.OPS[0].func(Buffer.from(X).toString('base64')), 'Wrappers removed:       base64');

  // ---------------- Fernet ----------------
  const F = FX.tok;
  const fr = T.parseFernet(F.fernet.token, { key: F.fernet.key });
  t.has('fernet verify', sumv(fr, 'Verification'), 'HMAC valid, decrypted 29 bytes');
  t.ok('fernet plaintext', JSON.stringify(fr.tree).includes('"admin"'));
  t.eq('fernet timestamp', sumv(fr, 'Created'), '2023-11-14T22:13:20Z');
  const fw = T.parseFernet(F.fernet.token, { key: 'A'.repeat(43) + '=' });
  t.ok('fernet wrong key', hasFinding(fw, /HMAC does not verify/));
  const ftr = T.parseFernet(F.fernet.token.slice(0, 40), {});
  t.ok('fernet truncated partial', ftr.tree.children.some((n) => n.key === 'timestamp') && ftr.warnings.some((w) => /truncated/.test(w)));
  t.ok('fernet detect', T.VIEWERS[0].detect(null, F.fernet.token) > 0.9);

  // ---------------- Macaroons ----------------
  for (const [k, sig] of [['mac_v1', F.mac_sig], ['mac_v2', F.mac2_sig], ['mac_v2_json', F.mac2_sig]]) {
    const isJson = k === 'mac_v2_json';
    const bytes = isJson ? null : Buffer.from(F[k], 'base64url');
    const r = T.parseMacaroon(bytes ? new Uint8Array(bytes) : null, isJson ? F[k] : null, { key: 'root-secret' });
    t.eq('macaroon verify ' + k, sumv(r, 'Verification'), 'signature valid');
    t.ok('macaroon signature ' + k, JSON.stringify(r.tree).includes(sig));
    t.has('macaroon caveats ' + k, sumv(r, 'Caveats'), '1 third-party');
    if (!isJson) t.ok('macaroon detect ' + k, T.VIEWERS[1].detect(new Uint8Array(bytes), null) > 0.8);
  }
  const mw = T.parseMacaroon(new Uint8Array(Buffer.from(F.mac_v1, 'base64url')), null, { key: 'nope' });
  t.ok('macaroon wrong key', hasFinding(mw, /does not match/));
  const mt = T.parseMacaroon(new Uint8Array(Buffer.from(F.mac_v1, 'base64url')).slice(0, 50), null, {});
  t.ok('macaroon truncated partial', mt.tree.children.length >= 1 && mt.warnings.length > 0);

  // ---------------- Signed cookies ----------------
  t.has('django sha256', sumv(T.parseSignedCookie(F.django, { secret: 'django-insecure-secret' }), 'Verification'), 'valid (salt django.core.signing)');
  t.has('django session compressed', sumv(T.parseSignedCookie(F.django_sess, { secret: 'django-insecure-secret' }), 'Verification'), 'signed_cookies');
  t.has('django sha1', sumv(T.parseSignedCookie(F.django_sha1, { secret: 's3' }), 'Verification'), 'valid');
  t.eq('django wrong secret', sumv(T.parseSignedCookie(F.django, { secret: 'x' }), 'Verification'), 'mismatch');
  t.ok('django decoded payload', JSON.stringify(T.parseSignedCookie(F.django, {}).tree).includes('"perm"'));
  t.eq('rails signed', sumv(T.parseSignedCookie('_app_user=' + F.rails_signed, { secret: F.rails_skb }), 'Verification'), 'valid');
  const rg = T.parseSignedCookie(F.rails_gcm, { secret: F.rails_skb });
  t.eq('rails gcm decrypt', sumv(rg, 'Decryption'), 'OK');
  t.eq('rails gcm purpose', sumv(rg, 'Purpose'), 'cookie._app_session');
  t.eq('express verify (rotation)', sumv(T.parseSignedCookie('connect.sid=' + encodeURIComponent(F.express), { secret: 'old\nkeyboard cat' }), 'Verification'), 'valid');
  t.eq('express wrong', sumv(T.parseSignedCookie(F.express, { secret: 'x' }), 'Verification'), 'mismatch');
  t.ok('signed cookie detect', [F.django, F.rails_gcm, F.express, F.rails_signed].every((s) => T.VIEWERS[2].detect(null, s) > 0.8));
  t.eq('signed cookie unknown', T.parseSignedCookie('hello', {}).ok, false);

  // ---------------- AWS SigV4 ----------------
  const auth = 'Authorization: AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=' + F.sigv4.sig + '\nx-amz-date: 20150830T123600Z';
  t.eq('sigv4 AWS doc signature', F.sigv4.sig, '5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7');
  t.eq('sigv4 recompute', sumv(T.parseSigv4(auth, { secret: F.sigv4.secret, canonical: F.sigv4.creq }), 'Recomputed signature'), 'matches');
  t.eq('sigv4 recompute wrong secret', sumv(T.parseSigv4(auth, { secret: 'x', canonical: F.sigv4.creq }), 'Recomputed signature'), 'differs');
  const pre = 'https://b.s3.amazonaws.com/k?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIAY34FZKBOKMUTVV7A%2F20240101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20240101T000000Z&X-Amz-Expires=900&X-Amz-SignedHeaders=host&X-Amz-Security-Token=FwoGZX&X-Amz-Signature=' + 'a'.repeat(64);
  const pr = T.parseSigv4(pre, { now: Date.parse('2024-01-01T00:05:00Z') });
  t.eq('sigv4 account decode', sumv(pr, 'Account (decoded)'), '609629065308');
  t.ok('sigv4 presigned token finding', hasFinding(pr, /Session token inside the URL/));
  t.has('sigv4 presigned expiry', sumv(pr, 'Expires'), '2024-01-01T00:15:00');
  t.ok('sigv4 detect', T.VIEWERS[3].detect(null, auth) > 0.9 && T.VIEWERS[3].detect(null, pre) > 0.9);

  // ---------------- otpauth ----------------
  const mg = T.parseOtpauth(F.mig);
  t.eq('migration accounts', sumv(mg, 'Accounts'), '2');
  t.ok('migration secret b32', JSON.stringify(mg.tree).includes(F.mig_b32_2));
  t.ok('migration entry 1', JSON.stringify(mg.tree).includes('AEBAGBAFAYDQQCIK'));
  t.ok('migration embedded otpauth', mg.embedded.length === 2 && mg.embedded.every((e) => e.hint === 'otpauth' && /^otpauth:\/\/(totp|hotp)\//.test(e.text)));
  t.ok('migration secrets not in findings', !mg.findings.some((f) => (f.title + f.detail).includes(F.mig_b32_2)));
  const ot = T.parseOtpauth('otpauth://totp/ACME:jo@x.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME&period=60');
  t.has('otpauth parse', sumv(ot, 'Algorithm'), 'SHA1, 6 digits, 60 s');
  t.ok('otpauth secret bytes', JSON.stringify(ot.tree).includes('48656c6c6f21deadbeef'));
  t.ok('otpauth issuer mismatch', hasFinding(T.parseOtpauth('otpauth://totp/A:b?secret=JBSWY3DPEHPK3PXP&issuer=B'), /Issuer mismatch/));
  t.ok('otpauth hotp no counter', hasFinding(T.parseOtpauth('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP'), /HOTP without counter/));
  t.ok('otpauth truncated migration', T.parseOtpauth(F.mig.slice(0, 60)).warnings.length > 0 || !T.parseOtpauth(F.mig.slice(0, 60)).ok);

  // ---------------- robustness: ops never throw ----------------
  const ops = [...J.OPS, ...S.OPS, ...T.OPS];
  const junk = ['', 'garbage', '{', '\u0000\u0001', 'eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4R0NNIn0.abc', 'v4.public.AAAA', 'SAMLRequest=%%%', 's:abc', 'AWS4-HMAC-SHA256 Credential=x', 'otpauth://totp/x?secret=1!!'];
  let bad = 0;
  for (const op of ops) for (const j of junk) { try { const r = await op.func(j); if (typeof r !== 'string') bad++; } catch { bad++; } }
  t.eq('token ops never throw (' + ops.length * junk.length + ' calls)', bad, 0);
  t.ok('ops ids unique', new Set(ops.map((o) => o.id)).size === ops.length);
  const params = { ...J.PARAMS, ...T.PARAMS };
  t.ok('params prefixed', Object.keys(params).every((k) => k.startsWith('viewers')));
  t.ok('ops params defined', ops.every((o) => o.params.every((p) => params[p])));
  t.ok('viewer ids', [...J.VIEWERS, ...S.VIEWERS, ...T.VIEWERS].map((v) => v.id).join(',') === 'jwe,jwks,paseto,saml,fernet,macaroon,signed-cookie,aws-sigv4,otpauth');

  // ---- QA regressions (token viewers) ----
  {
    const zlib = await import('zlib');
    const crypto = await import('crypto');
    const R = await import('../../src/lib/viewers/registry.js');
    const JV = await import('../../src/lib/viewers/jwtViewer.js');
    const jv = JV.VIEWERS[0];
    const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const sig = Buffer.alloc(32, 7).toString('base64url');
    const NOW = 1765300000;
    // M1: Flask cookie is not a JWT
    const flask = 'eyJ1c2VyX2lkIjogMSwgIl9mcmVzaCI6IHRydWV9.axnFmw.6VRB5vlaIvHvSZeAzpmZgaFo2eA';
    t.eq('qa M1 flask cookie not jwt', jv.detect(null, flask), 0);
    const dm1 = await R.detectAll(flask);
    t.eq('qa M1 flask cookie -> signed-cookie', dm1[0] && dm1[0].viewer.id, 'signed-cookie');
    t.ok('qa M1 flask cookie no forgery claim', !(dm1[0].result || { findings: [] }).findings.some((f) => /Unsigned|forge/i.test(f.title + f.detail)));
    t.eq('qa M1 jwt without alg/typ rejected', jv.detect(null, b({ foo: 1 }) + '.' + b({ a: 1 }) + '.' + sig), 0);
    t.ok('qa M1 jwt with alg detected', jv.detect(null, b({ alg: 'HS256' }) + '.' + b({ a: 1 }) + '.' + sig) >= 0.9);
    const noAlg = await jv.parse(null, b({ typ: 'JWT' }) + '.' + b({ exp: NOW + 60 }) + '.' + sig, { now: NOW });
    t.ok('qa M1 missing alg is not a forgery claim', noAlg.findings.some((f) => f.title === 'No alg header' && f.severity === 'medium') && !noAlg.findings.some((f) => f.title === 'Unsigned token'));
    // M2: random base64url with "--" is not a Rails cookie
    const SC = T.VIEWERS.find((v) => v.id === 'signed-cookie');
    let claims = 0;
    for (let i = 0; i < 40; i++) {
      const s = crypto.randomBytes(10 + i).toString('base64url') + '--' + crypto.randomBytes(12).toString('base64url') + (i % 2 ? '--' + crypto.randomBytes(16).toString('base64url') : '');
      if (SC.detect(null, s) >= 0.5) claims++;
    }
    t.eq('qa M2 random -- strings claimed as Rails', claims, 0);
    const gcmShape = Buffer.from('payload-bytes').toString('base64') + '--' + crypto.randomBytes(12).toString('base64') + '--' + crypto.randomBytes(16).toString('base64');
    t.ok('qa M2 real Rails GCM shape still detected', SC.detect(null, gcmShape) >= 0.85);
    t.ok('qa M2 legacy Rails digest still detected', SC.detect(null, Buffer.from('{"a":1}').toString('base64') + '--' + 'ab'.repeat(20)) >= 0.85);
    // m5: time handling
    const tok = (p) => b({ alg: 'HS256' }) + '.' + b(p) + '.' + sig;
    const strExp = await jv.parse(null, tok({ exp: String(NOW + 3600) }), { now: NOW });
    t.ok('qa m5 string exp: no "never"/"No exp claim" contradiction', !strExp.findings.some((f) => f.title === 'No exp claim') && !JSON.stringify(strExp.summary).includes('never') && strExp.findings.some((f) => f.title === 'exp is a string'));
    const absurd = await jv.parse(null, tok({ exp: 1e300 }), { now: NOW });
    t.ok('qa m5 absurd exp -> far future', JSON.stringify(absurd.summary).includes('far future (year > 9999)') && !JSON.stringify(absurd).includes('e+295'));
    const ms = await jv.parse(null, tok({ exp: (NOW + 3600) * 1000 }), { now: NOW });
    t.ok('qa m5 millisecond exp recognised', ms.findings.some((f) => f.title === 'exp looks like milliseconds') && !ms.findings.some((f) => f.title === 'Token expired'));
    const neg = await jv.parse(null, tok({ exp: NOW + 60, iat: -100 }), { now: NOW });
    t.ok('qa m5 negative iat flagged', neg.findings.some((f) => f.title === 'Negative iat'));
    // m7: oct jwk, kid strings
    const oct = await jv.parse(null, b({ alg: 'HS256', jwk: { kty: 'oct', k: 'c2VjcmV0' } }) + '.' + b({ exp: NOW + 60 }) + '.' + sig, { now: NOW });
    t.ok('qa m7 oct jwk only secret-key finding', oct.findings.some((f) => /secret key material/.test(f.title)) && !oct.findings.some((f) => /Embedded public key/.test(f.title)));
    for (const k of ["1' OR '1'='1", '../../etc/passwd', 'file:///k.pem', 'a|b', 'x$(id)']) {
      const r = await jv.parse(null, b({ alg: 'HS256', kid: k }) + '.' + b({ exp: NOW + 60 }) + '.' + sig, { now: NOW });
      t.eq('qa m7 kid ' + k, r.findings.filter((f) => f.title === 'kid looks like an injection or lookup string').length, 1);
    }
    const plainKid = await jv.parse(null, b({ alg: 'HS256', kid: 'key-2024-01' }) + '.' + b({ exp: NOW + 60 }) + '.' + sig, { now: NOW });
    t.ok('qa m7 ordinary kid not flagged', !plainKid.findings.some((f) => /kid/.test(f.title)));
    // m8: JWE JSON beats JSON, RSA1_5 finding once
    const jweJson = JSON.stringify({ protected: b({ alg: 'RSA1_5', enc: 'A128GCM' }), encrypted_key: 'AAAA', iv: crypto.randomBytes(12).toString('base64url'), ciphertext: 'AAAAAA', tag: crypto.randomBytes(16).toString('base64url') });
    const dj = await R.detectAll(jweJson);
    t.eq('qa m8 JWE JSON top', dj[0] && dj[0].viewer.id, 'jwe');
    const rj = await R.parseWith('jwe', jweJson);
    t.eq('qa m8 RSA1_5 finding once', rj.findings.filter((f) => f.title === 'RSA1_5 key encryption').length, 1);
    // c4: short notes, explanations in help
    const hs = await jv.parse(null, tok({ exp: NOW + 60 }), { now: NOW });
    const alg = hs.tree.children[0].children.find((c) => c.key === 'alg');
    t.ok('qa c4 alg note short, help long', alg.note === 'HMAC-SHA256' && /symmetric/.test(alg.help));
    // B1: decompression caps (JWE zip=DEF, Flask/Django zlib)
    const key = crypto.randomBytes(32);
    const hdr = b({ alg: 'dir', enc: 'A256GCM', zip: 'DEF' });
    const pt = zlib.deflateRawSync(Buffer.alloc(40 << 20));
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key, iv); c.setAAD(Buffer.from(hdr));
    const ct = Buffer.concat([c.update(pt), c.final()]);
    const bomb = [hdr, '', iv.toString('base64url'), ct.toString('base64url'), c.getAuthTag().toString('base64url')].join('.');
    const t0 = Date.now();
    const rb = await R.parseWith('jwe', bomb, { key: JSON.stringify({ kty: 'oct', k: key.toString('base64url') }) });
    t.ok('qa B1 JWE zip=DEF capped with HIGH finding', rb.findings.some((f) => f.severity === 'high' && f.title === 'possible decompression bomb' && /decompression limit reached \(\d+(\.\d)? MB, ratio \d+:1\)/.test(f.detail)), JSON.stringify(rb.findings.slice(0, 2)));
    t.ok('qa B1 JWE bomb fast', Date.now() - t0 < 10000, (Date.now() - t0) + 'ms');
    const z = zlib.deflateSync(Buffer.alloc(40 << 20)).toString('base64url');
    const rf = await R.parseWith('signed-cookie', '.' + z + '.axnFmw.6VRB5vlaIvHvSZeAzpmZgaFo2eA');
    t.ok('qa B1 Flask zlib capped', rf.findings.some((f) => f.title === 'possible decompression bomb'));
    const rd = await R.parseWith('signed-cookie', '.' + z + ':1kXyZa:' + 'A'.repeat(43));
    t.ok('qa B1 Django zlib capped', rd.findings.some((f) => f.title === 'possible decompression bomb'));
    const rl = await R.parseWith('jwe', bomb, { key: JSON.stringify({ kty: 'oct', k: key.toString('base64url') }), limits: { maxRatio: 1e9, maxLayerBytes: 64 << 20 } });
    t.ok('qa B1 raised limits decode fully', !rl.findings.some((f) => f.title === 'possible decompression bomb'));
  }
}
