// RFC 8032 EdDSA conformance for every EdDSA op (Ed25519, Ed25519ctx,
// Ed25519ph, Ed448, Ed448ph), sign and verify.
//
// Ground truth:
//   - tests/rfc8032.vectors.json: ALL vectors of RFC 8032 sections 7.1-7.5,
//     parsed from the RFC text and independently re-signed / verified with
//     OpenSSL 3.6 (pkeyutl, instance + hexcontext-string) and Node crypto.
//   - OpenSSL CLI as a live oracle (when installed): 20 random messages per
//     scheme, signed with Cipher and verified by OpenSSL, signed by OpenSSL and
//     verified by Cipher, and the deterministic signatures compared.
//
// Each vector is run through three input paths: the raw-bytes pipeline value
// (an uploaded file / earlier step's bytes, via runRecipe - the UI path), the
// data: URL that path hands the op (applyOperation), and for the 'signatures'
// ops also the hex string form. Verify must accept the RFC signature and
// reject single-bit flips in R and in S.
//
// The Ed448 and Ed448ph ops take an optional context (edContext +
// contextFormat; absent = empty context), so the two Ed448 context vectors
// (7.4 "1 octet (with context)", 7.5 "TEST abc (with context)") run through
// the ops like every other vector; verify without the context must reject them.

import { createServer } from 'vite';
import { webcrypto, randomBytes } from 'crypto';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'fs';
import { spawnSync } from 'child_process';
import { tmpdir } from 'os';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const __dirname = dirname(fileURLToPath(import.meta.url));
const { vectors: V } = JSON.parse(readFileSync(join(__dirname, 'rfc8032.vectors.json'), 'utf8'));

const server = await createServer({ server: { middlewareMode: true }, logLevel: 'silent' });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const P = await server.ssrLoadModule('./src/lib/pipeline/pipeline.js');
const { applyOperation, runRecipe } = mod;

let pass = 0, fail = 0, skip = 0;
const fails = [];
function check(name, cond) {
  if (cond) pass++;
  else { fail++; fails.push(name); console.log(`FAIL  ${name}`); }
}

const hex = (b) => Buffer.from(b).toString('hex');
const unhex = (h) => Uint8Array.from(Buffer.from(h, 'hex'));
const dataUrl = (h) => 'data:application/octet-stream;base64,' + Buffer.from(h, 'hex').toString('base64');
const bytesVal = (h) => P.makeBytesValue(unhex(h), { name: 'msg.bin' });
const flip = (sigHex, byte, bit = 0) => { const b = unhex(sigHex); b[byte] ^= 1 << bit; return hex(b); };
const norm = (v) => (P.isBytesValue(v) ? hex(v.bytes) : String(v ?? '').trim().toLowerCase());

// op ids + param names per scheme
const OPS = {
  Ed25519: { sign: 'ed25519_sign', verify: 'ed25519_verify', sk: 'ed25519PrivateKey', pk: 'ed25519PublicKey', sig: 'ecSignature', hexIn: false },
  Ed448: { sign: 'ed448_sign', verify: 'ed448_verify', sk: 'ed25519PrivateKey', pk: 'ed25519PublicKey', sig: 'ecSignature', ctx: true, optCtx: true, hexIn: false },
  Ed25519ctx: { sign: 'ed25519ctx_sign', verify: 'ed25519ctx_verify', sk: 'edPrivateKey', pk: 'edPublicKey', sig: 'edSignature', ctx: true, hexIn: true },
  Ed25519ph: { sign: 'ed25519ph_sign', verify: 'ed25519ph_verify', sk: 'edPrivateKey', pk: 'edPublicKey', sig: 'edSignature', hexIn: true },
  Ed448ph: { sign: 'ed448ph_sign', verify: 'ed448ph_verify', sk: 'edPrivateKey', pk: 'edPublicKey', sig: 'edSignature', ctx: true, optCtx: true, hexIn: true },
};
// Ed448 / Ed448ph: no context = the params are left out (stored recipes)
const ctxP = (o, ctx) => (o.ctx && (ctx || !o.optCtx) ? { edContext: ctx, contextFormat: 'hex' } : {});
const signParams = (o, sk, ctx) => ({ [o.sk]: sk, ...ctxP(o, ctx) });
const verifyParams = (o, pk, sig, ctx) => ({ [o.pk]: pk, [o.sig]: sig, ...ctxP(o, ctx) });

async function viaRecipe(id, msgHex, params) {
  const r = await runRecipe(bytesVal(msgHex), [{ id, params }], { sliceMs: Infinity });
  return r.ok ? norm(r.value) : 'ERR: ' + (r.error && r.error.message);
}
// input forms: [label, runner(id, msgHex, params)]
function inputForms(o, msgHex) {
  const forms = [
    ['data URL', async (id, p) => norm(await applyOperation(id, dataUrl(msgHex), p))],
  ];
  // the pipeline does not run a step on an empty input; the empty-message
  // vectors go in as the empty string instead
  if (msgHex === '') forms.push(['empty text', async (id, p) => norm(await applyOperation(id, '', p))]);
  else forms.push(['bytes value', (id, p) => viaRecipe(id, msgHex, p)]);
  if (o.hexIn && msgHex !== '') forms.push(['hex text', async (id, p) => norm(await applyOperation(id, msgHex, p))]);
  return forms;
}

try {
  // -------------------------------------------------------------------------
  // RFC 8032 section 7 known-answer vectors
  // -------------------------------------------------------------------------
  let opVectors = 0, ctx448 = 0;
  for (const v of V) {
    const o = OPS[v.scheme];
    const tag = `${v.section} ${v.scheme} "${v.name}"`;
    if (v.ctx && o.optCtx) {
      ctx448++;
      // without the context param (or with an empty one) the signature does not verify
      check(`${tag} verify without context rejects it`, norm(await applyOperation(o.verify, dataUrl(v.msg), { [o.pk]: v.pk, [o.sig]: v.sig })) === 'invalid');
      check(`${tag} verify with empty context rejects it`, norm(await applyOperation(o.verify, dataUrl(v.msg), { [o.pk]: v.pk, [o.sig]: v.sig, edContext: '', contextFormat: 'text' })) === 'invalid');
      check(`${tag} context as Base64 == hex`, norm(await applyOperation(o.sign, dataUrl(v.msg), { [o.sk]: v.sk, edContext: Buffer.from(v.ctx, 'hex').toString('base64'), contextFormat: 'base64' })) === v.sig);
    }
    if (!v.ctx && o.optCtx) {
      // an explicit empty context is plain Ed448 / Ed448ph
      check(`${tag} empty context == no context`, norm(await applyOperation(o.sign, dataUrl(v.msg), { [o.sk]: v.sk, edContext: '', contextFormat: 'text' })) === v.sig);
    }
    opVectors++;
    const half = v.sig.length / 4; // byte index in the middle of S
    for (const [label, run] of inputForms(o, v.msg)) {
      const t = `${tag} [${label}]`;
      check(`${t} sign == RFC`, (await run(o.sign, signParams(o, v.sk, v.ctx))) === v.sig);
      check(`${t} verify RFC sig`, (await run(o.verify, verifyParams(o, v.pk, v.sig, v.ctx))) === 'valid');
      check(`${t} verify rejects bit flip in R`, (await run(o.verify, verifyParams(o, v.pk, flip(v.sig, 0), v.ctx))) === 'invalid');
      check(`${t} verify rejects bit flip in S`, (await run(o.verify, verifyParams(o, v.pk, flip(v.sig, half + 3, 5), v.ctx))) === 'invalid');
    }
    if (o.ctx && v.ctx) {
      const other = v.ctx === '666f6f' ? '626172' : '666f6f';
      check(`${tag} verify rejects another context`, norm(await applyOperation(o.verify, dataUrl(v.msg), verifyParams(o, v.pk, v.sig, other))) === 'invalid');
      check(`${tag} context as text == hex`, norm(await applyOperation(o.sign, dataUrl(v.msg), { [o.sk]: v.sk, edContext: Buffer.from(v.ctx, 'hex').toString('latin1'), contextFormat: 'text' })) === v.sig);
    }
    if (v.msg !== '') {
      check(`${tag} verify rejects a changed message`, norm(await applyOperation(o.verify, dataUrl(flip(v.msg, 0, 0)), verifyParams(o, v.pk, v.sig, v.ctx))) === 'invalid');
    }
  }
  check('all 21 RFC 8032 section 7 vectors run through the ops (2 Ed448 context vectors)', V.length === 21 && opVectors === 21 && ctx448 === 2);
  for (const id of ['ed448_sign', 'ed448ph_sign']) {
    const v = V.find((x) => x.scheme === (id === 'ed448_sign' ? 'Ed448' : 'Ed448ph'));
    const r = await runRecipe(bytesVal('00'), [{ id, params: { [OPS[v.scheme].sk]: v.sk, edContext: 'a'.repeat(256), contextFormat: 'text' } }], { sliceMs: Infinity });
    check(`${id} 256-byte context is an error`, !r.ok && /0-255/.test(r.error && r.error.message));
  }

  // -------------------------------------------------------------------------
  // OpenSSL CLI cross-check: 20 random messages per scheme, both directions
  // -------------------------------------------------------------------------
  const PRE = {
    ed25519: ['302e020100300506032b657004220420', '302a300506032b6570032100', 32],
    ed448: ['3047020100300506032b6571043b0439', '3043300506032b6571033a00', 57],
  };
  const dir = mkdtempSync(join(tmpdir(), 'rfc8032-'));
  const pem = (h, label) => `-----BEGIN ${label}-----\n${Buffer.from(h, 'hex').toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '')}\n-----END ${label}-----\n`;
  const ossl = (args) => spawnSync('openssl', args, { encoding: 'buffer' });
  const instOpts = (inst, ctx) => ['-pkeyopt', 'instance:' + inst, ...(ctx ? ['-pkeyopt', 'hexcontext-string:' + ctx] : [])];
  function osslSign(inst, fam, sk, msgHex, ctx) {
    writeFileSync(join(dir, 'sk.pem'), pem(PRE[fam][0] + sk, 'PRIVATE KEY'));
    writeFileSync(join(dir, 'm.bin'), Buffer.from(msgHex, 'hex'));
    const r = ossl(['pkeyutl', '-sign', '-rawin', '-inkey', join(dir, 'sk.pem'), '-in', join(dir, 'm.bin'), ...instOpts(inst, ctx)]);
    return r.status === 0 ? r.stdout.toString('hex') : 'ERR ' + r.stderr.toString();
  }
  function osslVerify(inst, fam, pk, msgHex, sigHex, ctx) {
    writeFileSync(join(dir, 'pk.pem'), pem(PRE[fam][1] + pk, 'PUBLIC KEY'));
    writeFileSync(join(dir, 'm.bin'), Buffer.from(msgHex, 'hex'));
    writeFileSync(join(dir, 's.bin'), Buffer.from(sigHex, 'hex'));
    const r = ossl(['pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', join(dir, 'pk.pem'), '-in', join(dir, 'm.bin'), '-sigfile', join(dir, 's.bin'), ...instOpts(inst, ctx)]);
    return r.status === 0 && /Verified Successfully/.test(r.stdout.toString());
  }
  const probe = ossl(['version']);
  const v0 = V.find((x) => x.scheme === 'Ed25519ctx');
  const haveOssl = probe.status === 0 && osslSign('Ed25519ctx', 'ed25519', v0.sk, v0.msg, v0.ctx) === v0.sig;
  if (!haveOssl) {
    skip++;
    console.log('SKIP  OpenSSL cross-check (openssl 3.x CLI with EdDSA instances not available)');
  } else {
    const N = 20;
    for (const inst of ['Ed25519', 'Ed25519ctx', 'Ed25519ph', 'Ed448', 'Ed448ph']) {
      const o = OPS[inst];
      const fam = inst.startsWith('Ed25519') ? 'ed25519' : 'ed448';
      let agree = 0;
      for (let i = 0; i < N; i++) {
        const seed = hex(randomBytes(PRE[fam][2]));
        const kg = String(await applyOperation(`${fam}_keygen`, seed, {}));
        const pk = /PublicKey:\s*([0-9a-f]+)/.exec(kg)[1];
        const msg = hex(randomBytes(1 + (randomBytes(2).readUInt16BE(0) % 400)));
        // Ed448 / Ed448ph: every other message without a context
        const ctx = o.ctx && !(o.optCtx && i % 2 === 0) ? hex(randomBytes(1 + (randomBytes(1)[0] % 255))) : '';
        const ours = norm(await applyOperation(o.sign, dataUrl(msg), signParams(o, seed, ctx)));
        const theirs = osslSign(inst, fam, seed, msg, ctx);
        const okTheirVerify = osslVerify(inst, fam, pk, msg, ours, ctx);
        const okOurVerify = norm(await applyOperation(o.verify, dataUrl(msg), verifyParams(o, pk, theirs, ctx))) === 'valid';
        const rejectFlip = norm(await applyOperation(o.verify, dataUrl(msg), verifyParams(o, pk, flip(theirs, 7, 2), ctx))) === 'invalid'
          && !osslVerify(inst, fam, pk, msg, flip(ours, 7, 2), ctx);
        const same = ours === theirs;
        if (okTheirVerify && okOurVerify && rejectFlip && same) agree++;
        else console.log(`  ${inst} #${i}: osslVerify(ours)=${okTheirVerify} ourVerify(ossl)=${okOurVerify} flip=${rejectFlip} same=${same}`);
      }
      console.log(`  OpenSSL cross-check ${inst}: ${agree}/${N} agree (both directions, identical signatures, flips rejected)`);
      check(`OpenSSL cross-check ${inst} ${N}/${N}`, agree === N);
    }
  }
  rmSync(dir, { recursive: true, force: true });

  // -------------------------------------------------------------------------
  // The other 'signatures' verifiers on the raw-bytes path (same decoder):
  // RFC 8554 LMS/HSS test cases and the Wycheproof RSA vectors as bytes values
  // -------------------------------------------------------------------------
  const SV = JSON.parse(readFileSync(join(__dirname, 'sigVariants.vectors.json'), 'utf8'));
  for (const n of [1, 2]) {
    const p = { hbsSignature: SV.lms['sig' + n], hbsPublicKey: SV.lms['pk' + n] };
    check(`LMS/HSS RFC 8554 TC${n} [bytes value] valid`, /^valid/.test(await viaRecipe('lms_verify', SV.lms['msg' + n], p)));
    check(`LMS/HSS RFC 8554 TC${n} [data URL] valid`, /^valid/.test(String(await applyOperation('lms_verify', dataUrl(SV.lms['msg' + n]), p))));
    check(`LMS/HSS RFC 8554 TC${n} [bytes value] changed message invalid`, /^invalid/.test(await viaRecipe('lms_verify', flip(SV.lms['msg' + n], 0, 0), p)));
  }
  const pssP = (s) => ({ rsaSignature: s, rsaKey: SV.pss.pem, sigHash: 'SHA-256', saltLength: SV.pss.sLen });
  if (SV.pss.valid.msg) check('RSA-PSS Wycheproof [bytes value] valid', (await viaRecipe('rsa_pss_verify', SV.pss.valid.msg, pssP(SV.pss.valid.sig))) === 'valid');
  const pk1P = (s) => ({ rsaSignature: s, rsaKey: SV.pkcs1.pem, sigHash: 'SHA-256' });
  if (SV.pkcs1.valid.msg) check('RSASSA-PKCS1-v1_5 Wycheproof [bytes value] valid', (await viaRecipe('rsa_pkcs1v15_verify', SV.pkcs1.valid.msg, pk1P(SV.pkcs1.valid.sig))) === 'valid');
} catch (e) {
  fail++;
  console.log('EXCEPTION', e && e.stack ? e.stack : e);
}

await server.close();
console.log(`\nrfc8032.test.mjs: ${pass} passed, ${fail} failed${skip ? `, ${skip} skipped` : ''}`);
if (fails.length) console.log('Failures:\n  ' + fails.join('\n  '));
process.exit(fail ? 1 : 0);
