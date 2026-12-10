// SSH <-> PEM, OKP PEM <-> JWK and PKCS#12 extraction against OpenSSL /
// ssh-keygen (fixtures generated at run time; skipped when the tools are missing).
// Run from the cipher-service root:  node tests/keyConvert.test.mjs
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import { readFileSync, writeFileSync, chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
const server = await createServer({ server: { middlewareMode: true }, logLevel: 'error' });
const { applyOperation, runRecipe } = await server.ssrLoadModule('./src/lib/index.js');
const { makeBytesValue } = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');
const D = mkdtempSync(join(tmpdir(), 'kconv-'));
const R = (f) => readFileSync(`${D}/${f}`, 'utf8');
const der = (pem) => String(pem).replace(/-----[^-]+-----|\s/g, '');
const sh = (cmd, args, input) => execFileSync(cmd, args, { input, stdio: ['pipe', 'pipe', 'pipe'], cwd: D }).toString();
const two = (l) => l.trim().split(/\s+/).slice(0, 2).join(' ');
let pass = 0, fail = 0;
const ok = (c, n, x) => { if (c) pass++; else { fail++; console.log('FAIL', n, x ? String(x).slice(0, 300) : ''); } };
let tools = true;
try { sh('openssl', ['version']); sh('which', ['ssh-keygen']); } catch { tools = false; }

if (tools) {
  for (const t of ['rsa', 'ecdsa', 'ed25519']) {
    sh('ssh-keygen', ['-q', '-t', t, '-N', '', '-C', 'c@' + t, '-f', 'id_' + t]);
    if (t !== 'ed25519') writeFileSync(`${D}/id_${t}.spki.pem`, sh('ssh-keygen', ['-e', '-m', 'PKCS8', '-f', 'id_' + t + '.pub']));
    writeFileSync(`${D}/id_${t}.p8`, R('id_' + t));
    chmodSync(`${D}/id_${t}.p8`, 0o600);
    if (t !== 'ed25519') sh('ssh-keygen', ['-q', '-p', '-N', '', '-P', '', '-m', 'PKCS8', '-f', 'id_' + t + '.p8']);
  }
  sh('ssh-keygen', ['-q', '-t', 'ecdsa', '-b', '384', '-N', '', '-f', 'id_ec384']);
  writeFileSync(`${D}/id_ec384.spki.pem`, sh('ssh-keygen', ['-e', '-m', 'PKCS8', '-f', 'id_ec384.pub']));
  for (const a of ['ed25519', 'ed448', 'x25519', 'x448']) sh('openssl', ['genpkey', '-algorithm', a, '-out', a + '.pem']);

  for (const t of ['rsa', 'ecdsa', 'ec384', 'ed25519']) {
    const pub = R(`id_${t}.pub`);
    const priv = R(`id_${t}`);
    const spkiRaw = t === 'ed25519' ? sh('openssl', ['pkey', '-pubout'], await applyOperation('ssh_to_pem', priv, {})) : R(`id_${t}.spki.pem`);
    // macOS ssh-keygen writes explicit EC parameters: normalise to the named curve
    const spki = /ec/.test(t) ? sh('openssl', ['ec', '-pubin', '-pubout', '-param_enc', 'named_curve'], spkiRaw) : spkiRaw;
    const p1 = await applyOperation('ssh_to_pem', pub, {});
    ok(der(p1) === der(spki), `${t}: OpenSSH line -> SPKI = ssh-keygen -e -m PKCS8`, p1);
    const p2 = await applyOperation('ssh_to_pem', priv, {});
    ok(/BEGIN PRIVATE KEY/.test(p2) && der(sh('openssl', ['pkey', '-pubout'], p2)) === der(spki), `${t}: openssh-key-v1 -> PKCS#8 (openssl pkey -pubout matches)`, p2);
    if (t !== 'ed25519' && t !== 'ec384') { const norm = (x) => /ec/.test(t) ? (sh('openssl', ['pkey', '-text', '-noout'], x).match(/priv:[\s\S]*?(?=ASN1|NIST|Field|$)/) || [''])[0] : sh('openssl', ['pkey'], x); ok(norm(p2) && norm(p2) === norm(R(`id_${t}.p8`)), `${t}: PKCS#8 = ssh-keygen -p -m PKCS8 (via openssl pkey)`); }
    const s1 = await applyOperation('pem_to_ssh', spkiRaw, { sshComment: 'me@x' });
    ok(two(s1) === two(pub) && /me@x\n$/.test(s1), `${t}: SPKI -> OpenSSH line`, s1);
    if (t !== 'ed25519') ok(two(sh('ssh-keygen', ['-i', '-m', 'PKCS8', '-f', '/dev/stdin'], spkiRaw)) === two(s1), `${t}: = ssh-keygen -i -m PKCS8`);
    const s2 = await applyOperation('pem_to_ssh', p2, { sshComment: 'c2' });
    writeFileSync(`${D}/out_${t}`, s2); chmodSync(`${D}/out_${t}`, 0o600);
    ok(/BEGIN OPENSSH PRIVATE KEY/.test(s2) && two(sh('ssh-keygen', ['-y', '-f', `${D}/out_${t}`])) === two(pub), `${t}: PKCS#8 -> openssh-key-v1 (ssh-keygen -y reads it)`, s2);
    const s3 = await applyOperation('pem_to_ssh', p2, { sshPemPart: 'public' });
    ok(two(s3) === two(pub), `${t}: private -> public line`);
  }
  // openssl ed25519 PEM -> ssh private -> ssh-keygen -y; and line matches openssl public
  {
    const pem = R('ed25519.pem');
    const s = await applyOperation('pem_to_ssh', pem, {});
    writeFileSync(`${D}/out_oed`, s); chmodSync(`${D}/out_oed`, 0o600);
    const line = sh('ssh-keygen', ['-y', '-f', `${D}/out_oed`]);
    const back = await applyOperation('ssh_to_pem', line, {});
    ok(der(back) === der(sh('openssl', ['pkey', '-pubout'], pem)), 'openssl Ed25519 -> OpenSSH -> SPKI round trip = openssl pkey -pubout');
  }
  // OKP PEM <-> JWK vs openssl
  for (const f of ['ed25519', 'ed448', 'x25519', 'x448']) {
    const pem = R(`${f}.pem`);
    const jwk = JSON.parse(await applyOperation('pem_to_jwk', pem, {}));
    const pubDer = execFileSync('openssl', ['pkey', '-pubout', '-outform', 'DER'], { input: pem });
    const x = pubDer.subarray(pubDer.length - Buffer.from(jwk.x, 'base64url').length);
    ok(jwk.kty === 'OKP' && jwk.d && Buffer.from(jwk.x, 'base64url').equals(x), `${f}: PEM -> JWK (x = openssl public key)`, JSON.stringify(jwk));
    const back = await applyOperation('jwk_to_pem', JSON.stringify(jwk), {});
    ok(sh('openssl', ['pkey'], back) === sh('openssl', ['pkey'], pem), `${f}: JWK -> PKCS#8 PEM = original (openssl pkey)`, back);
    const pubJwk = JSON.parse(await applyOperation('pem_to_jwk', sh('openssl', ['pkey', '-pubout'], pem), {}));
    ok(!pubJwk.d && pubJwk.x === jwk.x, `${f}: SPKI -> public JWK`);
    const pubBack = await applyOperation('jwk_to_pem', JSON.stringify(pubJwk), {});
    ok(der(pubBack) === der(sh('openssl', ['pkey', '-pubout'], pem)), `${f}: public JWK -> SPKI = openssl pkey -pubout`);
  }

  // ---- uploaded files through the pipeline (bytes values) ----
  {
    const file = (f) => makeBytesValue(new Uint8Array(readFileSync(`${D}/${f}`)));
    const r1 = await runRecipe(file('id_ed25519.pub'), [{ id: 'ssh_to_pem', params: {} }]);
    ok(r1.ok && der(r1.value) === der(await applyOperation('ssh_to_pem', R('id_ed25519.pub'), {})), 'pipeline: OpenSSH .pub file -> SPKI', JSON.stringify(r1.error || r1.value));
    const r2 = await runRecipe(file('id_rsa.p8'), [{ id: 'pem_to_ssh', params: { sshPemPart: 'public' } }]);
    ok(r2.ok && two(String(r2.value)) === two(R('id_rsa.pub')), 'pipeline: PEM file -> OpenSSH line', JSON.stringify(r2.error || r2.value));
    const r3 = await runRecipe(file('ed448.pem'), [{ id: 'pem_to_jwk', params: {} }]);
    ok(r3.ok && /"crv": "Ed448"/.test(String(r3.value)), 'pipeline: Ed448 PEM file -> JWK', JSON.stringify(r3.error || r3.value));
    const r4 = await runRecipe(makeBytesValue(new TextEncoder().encode(String(r3.value))), [{ id: 'jwk_to_pem', params: {} }]);
    ok(r4.ok && sh('openssl', ['pkey'], String(r4.value)) === sh('openssl', ['pkey'], R('ed448.pem')), 'pipeline: JWK file -> PEM', JSON.stringify(r4.error || r4.value));
  }

  // ---- PKCS#12 (modern AES-256/PBKDF2, legacy RC2-40, 3DES, no password) ----
  sh('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-subj', '/CN=Test CA', '-days', '30']);
  sh('openssl', ['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=leaf.test']);
  sh('openssl', ['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.crt', '-days', '30']);
  const base = ['pkcs12', '-export', '-inkey', 'leaf.key', '-in', 'leaf.crt', '-certfile', 'ca.crt', '-name', 'leaf'];
  sh('openssl', [...base, '-passout', 'pass:s3cret', '-out', 'modern.p12']);
  sh('openssl', [...base, '-legacy', '-passout', 'pass:s3cret', '-out', 'legacy.p12']);
  sh('openssl', [...base, '-keypbe', 'PBE-SHA1-3DES', '-certpbe', 'PBE-SHA1-3DES', '-macalg', 'sha1', '-passout', 'pass:s3cret', '-out', 'des3.p12']);
  sh('openssl', ['pkcs12', '-export', '-keypbe', 'NONE', '-certpbe', 'NONE', '-inkey', 'leaf.key', '-in', 'leaf.crt', '-passout', 'pass:', '-out', 'nopass.p12']);
  const blocks = (pem) => (String(pem).match(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g) || []).map(der);
  for (const [f, pw] of [['modern', 's3cret'], ['legacy', 's3cret'], ['des3', 's3cret'], ['nopass', '']]) {
    const legacy = f === 'legacy' ? ['-legacy'] : [];
    const refKey = sh('openssl', ['pkcs12', ...legacy, '-in', f + '.p12', '-nodes', '-nocerts', '-passin', 'pass:' + pw]);
    const refCrt = sh('openssl', ['pkcs12', ...legacy, '-in', f + '.p12', '-nokeys', '-passin', 'pass:' + pw]);
    const b64 = readFileSync(`${D}/${f}.p12`).toString('base64');
    const k = await applyOperation('pkcs12_extract_key', b64, { p12Password: pw });
    ok(JSON.stringify(blocks(k)) === JSON.stringify(blocks(refKey)), `p12 ${f}: key = openssl pkcs12 -nodes -nocerts`, k);
    const c = await applyOperation('pkcs12_extract_certs', 'data:application/x-pkcs12;base64,' + b64, { p12Password: pw });
    ok(JSON.stringify(blocks(c)) === JSON.stringify(blocks(refCrt)), `p12 ${f}: certs = openssl pkcs12 -nokeys`, c);
    const pub = await applyOperation('extract_public_key', b64, { viewersPkiPassword: pw });
    const rr = await runRecipe(makeBytesValue(new Uint8Array(readFileSync(`${D}/${f}.p12`))), [{ id: 'pkcs12_extract_key', params: { p12Password: pw } }]);
    ok(rr.ok && JSON.stringify(blocks(rr.value)) === JSON.stringify(blocks(refKey)), `p12 ${f}: pipeline file upload -> key`, JSON.stringify(rr.error || rr.value));
    ok(der(pub) === der(sh('openssl', ['pkey', '-pubout'], refKey)), `p12 ${f}: Extract Public Key = openssl pkey -pubout`, pub);
    if (pw) {
      ok(/^Error: wrong password/.test(await applyOperation('pkcs12_extract_key', b64, { p12Password: 'nope' })), `p12 ${f}: wrong password named`);
      ok(/^Error: .*password protected/.test(await applyOperation('pkcs12_extract_certs', b64, {})), `p12 ${f}: missing password named`);
    }
  }
  const attrs = await applyOperation('pkcs12_extract_certs', readFileSync(`${D}/modern.p12`).toString('base64'), { p12Password: 's3cret', p12BagAttrs: true });
  ok(/^Bag Attributes\n    friendlyName: leaf\n    localKeyID: [0-9A-F ]+\nsubject=CN=leaf.test/.test(attrs), 'p12: bag attributes like openssl', attrs);
} else console.log('openssl / ssh-keygen not found: skipped');

rmSync(D, { recursive: true, force: true });
console.log(`keyConvert.test.mjs: ${pass} passed, ${fail} failed`);
await server.close();
process.exit(fail ? 1 : 0);
