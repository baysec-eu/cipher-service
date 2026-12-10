// .NET + Windows auth viewers: NRBF, ViewState, NTLM, SPNEGO, Kerberos, ccache, keytab.
// Fixtures were built with reference tools and the expected values recorded here:
//  - NRBF: pwsh 7.2 BinaryFormatter (benign data: string, int, int[], string[], ArrayList, Hashtable).
//  - ViewState: hand-built ObjectStateFormatter streams per the .NET reference-source token table.
//  - NTLM: impacket.ntlm getNTLMSSPType1/3 + NTLMAuthChallenge; NetNTLMv2 proof re-derived independently.
//  - Kerberos / ccache / keytab: impacket.krb5 (pyasn1) + impacket ccache/keytab, fields compared.
import * as reg from '../../src/lib/viewers/registry.js';
import * as nrbf from '../../src/lib/viewers/nrbf.js';
import * as ntlm from '../../src/lib/viewers/ntlm.js';
import * as krb from '../../src/lib/viewers/kerberos.js';

const F = {
  nrbfStr: 'AAEAAAD/////AQAAAAAAAAAGAQAAAAtoZWxsbyB3b3JsZAs=',
  nrbfInt: 'AAEAAAD/////AQAAAAAAAAAEAQAAAAxTeXN0ZW0uSW50MzIBAAAAB21fdmFsdWUACCoAAAAL',
  nrbfArr: 'AAEAAAD/////AQAAAAAAAAAPAQAAAAMAAAAIAQAAAAIAAAADAAAACw==',
  nrbfSArr: 'AAEAAAD/////AQAAAAAAAAARAQAAAAIAAAAGAgAAAAFhBgMAAAABYgs=',
  nrbfAList: 'AAEAAAD/////AQAAAAAAAAAEAQAAABxTeXN0ZW0uQ29sbGVjdGlvbnMuQXJyYXlMaXN0AwAAAAZfaXRlbXMFX3NpemUIX3ZlcnNpb24FAAAICAkCAAAAAwAAAAMAAAAQAgAAAAQAAAAGAwAAAANvbmUICAIAAAAIAQEKCw==',
  nrbfHash: 'AAEAAAD/////AQAAAAAAAAAEAQAAABxTeXN0ZW0uQ29sbGVjdGlvbnMuSGFzaHRhYmxlBwAAAApMb2FkRmFjdG9yB1ZlcnNpb24IQ29tcGFyZXIQSGFzaENvZGVQcm92aWRlcghIYXNoU2l6ZQRLZXlzBlZhbHVlcwAAAwMABQULCBxTeXN0ZW0uQ29sbGVjdGlvbnMuSUNvbXBhcmVyJFN5c3RlbS5Db2xsZWN0aW9ucy5JSGFzaENvZGVQcm92aWRlcgjsUTg/AgAAAAoKAwAAAAkCAAAACQMAAAAQAgAAAAIAAAAGBAAAAAFiBgUAAAABYRADAAAAAgAAAAYGAAAAA3N0cggIAQAAAAs=',
  vstate: '/wEPFgIAAAACKgAAAAUCaGlpAAECAwQFBgcICQoLDA0ODxAREhM=',
  vsEmb: '/wEPMiMAAQAAAP////8BAAAAAAAAAAYBAAAAC2hlbGxvIHdvcmxkC2k=',
  t1: 'TlRMTVNTUAABAAAANYKI4AAAAAAAAAAAAAAAAAAAAAA=',
  t2: 'TlRMTVNTUAACAAAACAAIADgAAAAFAoniASNFZ4mrze8AAAAAAAAAAGIAYgBAAAAACgBjRQAAAA9DAE8AUgBQAAEACABEAEMAMAAxAAIACABDAE8AUgBQAAMAHgBkAGMAMAAxAC4AYwBvAHIAcAAuAGwAbwBjAGEAbAAEABQAYwBvAHIAcAAuAGwAbwBjAGEAbAAHAAgAAJDTNrc02QEAAAAA',
  t3: 'TlRMTVNTUAADAAAAGAAYAFoAAAC6ALoAcgAAAAgACABAAAAACgAKAEgAAAAIAAgAUgAAABAAEAAsAQAABQKI4EMATwBSAFAAYQBsAGkAYwBlAFcAUwAwADEA1gQnnA0omUIP+mMZZ0UPQWRRTjl6YmxCAJvExa2Skh+OFbqOaM2jQgEBAAAAAAAAAJDTNrc02QFkUU45emJsQgAAAAABAAgARABDADAAMQACAAgAQwBPAFIAUAADAB4AZABjADAAMQAuAGMAbwByAHAALgBsAG8AYwBhAGwABAAUAGMAbwByAHAALgBsAG8AYwBhAGwABwAIAACQ0za3NNkBCQAoAGMAaQBmAHMALwBkAGMAMAAxAC4AYwBvAHIAcAAuAGwAbwBjAGEAbAAAAAAAVbMHgS8Q2t9tVYhkqF86WQ==',
  t3v1: 'TlRMTVNTUAADAAAAGAAYAFYAAAAYABgAbgAAAAgACABAAAAABgAGAEgAAAAIAAgATgAAAAAAAACGAAAAAQIAAEMATwBSAFAAYgBvAGIAVwBTADAAMQAQHCEij3OZMZPHVEBUfZS3XzIxOE2Hk4gv7N1h2pQewmnUbdEwupMSnEFm/gPyFwY=',
  asrep: 'a4HNMIHKoAMCAQWhAwIBC6MMGwpDT1JQLkxPQ0FMpBIwEKADAgEBoQkwBxsFYWxpY2WlWmFYMFagAwIBBaEMGwpDT1JQLkxPQ0FMoh8wHaADAgECoRYwFBsGa3JidGd0GwpDT1JQLkxPQ0FMoyAwHqADAgESoQMCAQKiEgQQqqqqqqqqqqqqqqqqqqqqqqZAMD6gAwIBF6EDAgEBojIEMBEiM0RVZneImQCqu8zd7v8zMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMw==',
  tgsrep: 'bYHYMIHVoAMCAQWhAwIBDaMMGwpDT1JQLkxPQ0FMpBIwEKADAgEBoQkwBxsFYWxpY2WlgYlhgYYwgYOgAwIBBaEMGwpDT1JQLkxPQ0FMoikwJ6ADAgECoSAwHhsITVNTUUxTdmMbEmRiLmNvcnAubG9jYWw6MTQzM6NDMEGgAwIBF6I6BDihssPU5fYHGCk6S1xtfo+QRERERERERERERERERERERERERERERERERERERERERERERERERERERKYbMBmgAwIBEKISBBBVVVVVVVVVVVVVVVVVVVVV',
  krberr: 'flgwVqADAgEFoQMCAR6kERgPMjAyNDAxMDIwMzA0MDVapQMCAQCmAwIBGakMGwpDT1JQLkxPQ0FMqh8wHaADAgECoRYwFBsGa3JidGd0GwpDT1JQLkxPQ0FM',
  ccache: 'BQQADAABAAhfAAAAAAAAAAAAAAEAAAABAAAACkNPUlAuTE9DQUwAAAAFYWxpY2UAAAABAAAAAQAAAApDT1JQLkxPQ0FMAAAABWFsaWNlAAAAAgAAAAIAAAAKQ09SUC5MT0NBTAAAAAZrcmJ0Z3QAAAAKQ09SUC5MT0NBTAASABIAICIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiXwAAAF8AAQBfAQAAXwIAAABQ4AAAAAAAAAAAAAAAAAAFYQUAAAAAAAAA',
  keytab: 'BQIAAABGAAEACkNPUlAuTE9DQUwABWFsaWNlAAAAAV8AAAABABIAIBERERERERERERERERERERERERERERERERERERERERERAAAAAA==',
};
const ASREP_HASH = '$krb5asrep$23$alice@CORP.LOCAL:11223344556677889900aabbccddeeff$3333333333333333333333333333333333333333333333333333333333333333';
const TGS_HASH = '$krb5tgs$23$*alice$CORP.LOCAL$MSSQLSvc/db.corp.local:1433*$a1b2c3d4e5f60718293a4b5c6d7e8f90$44444444444444444444444444444444444444444444444444444444444444444444444444444444';
const NTLMV2_HASH = 'alice::CORP:0123456789abcdef:009bc4c5ad92921f8e15ba8e68cda342:01010000000000000090d336b734d90164514e397a626c42000000000100080044004300300031000200080043004f005200500003001e0064006300300031002e0063006f00720070002e006c006f00630061006c000400140063006f00720070002e006c006f00630061006c00070008000090d336b734d9010900280063006900660073002f0064006300300031002e0063006f00720070002e006c006f00630061006c0000000000';

export async function run(t) {
  // --- NRBF ---
  const vStr = await nrbf.OPS[0].func(F.nrbfStr);
  t.has('nrbf string header', vStr, 'SerializationHeader');
  t.has('nrbf string value', vStr, 'hello world');
  const vInt = await nrbf.OPS[0].func(F.nrbfInt);
  t.has('nrbf int class', vInt, 'System.Int32');
  t.has('nrbf int value 42', vInt, '42');
  const vArr = await nrbf.OPS[0].func(F.nrbfArr);
  t.has('nrbf primitive array', vArr, /ArraySinglePrimitive/);
  t.has('nrbf array values', vArr, /1, 2, 3/);
  const vSArr = await nrbf.OPS[0].func(F.nrbfSArr);
  t.has('nrbf string array', vSArr, /ArraySingleString/);
  const vAList = await nrbf.OPS[0].func(F.nrbfAList);
  t.has('nrbf arraylist class', vAList, 'System.Collections.ArrayList');
  t.has('nrbf arraylist members', vAList, '_items');
  t.has('nrbf arraylist string', vAList, 'one');
  const vHash = await nrbf.OPS[0].func(F.nrbfHash);
  t.has('nrbf hashtable class', vHash, 'System.Collections.Hashtable');
  t.has('nrbf hashtable members', vHash, /LoadFactor/);
  t.has('nrbf hashtable member refs', vHash, /-> object/);
  t.has('nrbf hashtable keys value', vHash, /Keys/);

  // gadget detection: a hand-built class name
  const gad = Buffer.concat([
    Buffer.from([0, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0, 0, 0, 0]),
    Buffer.from([5, 2, 0, 0, 0]), // ClassWithMembersAndTypes id=2
    (() => { const s = 'System.Security.Claims.ClaimsIdentity'; return Buffer.concat([Buffer.from([s.length]), Buffer.from(s)]); })(),
    Buffer.from([0, 0, 0, 0]), // 0 members
    Buffer.from([0, 0, 0, 0]), // libId
    Buffer.from([11]),
  ]);
  const vGad = await nrbf.OPS[0].func(gad.toString('base64'));
  t.has('nrbf gadget flagged', vGad, /ClaimsIdentity/);

  // truncated NRBF -> partial + error, no throw
  const trunc = await nrbf.OPS[0].func(F.nrbfAList.slice(0, 40));
  t.ok('nrbf truncated no throw', typeof trunc === 'string');
  t.has('nrbf truncated partial', trunc, /SerializationHeader/);

  // --- ViewState ---
  const vs = await nrbf.OPS[1].func(F.vstate);
  t.has('viewstate OSF format', vs, /ObjectStateFormatter/);
  t.has('viewstate Pair', vs, 'Pair');
  t.has('viewstate ArrayList', vs, 'ArrayList');
  t.has('viewstate int 42', vs, '42');
  t.has('viewstate string hi', vs, 'hi');
  t.has('viewstate mac HMACSHA1', vs, /HMACSHA1/);
  const vsEmb = await nrbf.OPS[1].func(F.vsEmb);
  t.has('viewstate embedded BinaryFormatter', vsEmb, /BinaryFormatter/);
  t.has('viewstate embedded nrbf value', vsEmb, 'hello world');
  // no-MAC detection: strip the 20-byte tail
  const noMac = Buffer.from(F.vstate, 'base64').subarray(0, -20).toString('base64');
  const vsNoMac = await nrbf.OPS[1].func(noMac);
  t.has('viewstate no MAC finding', vsNoMac, /No ViewState MAC/);

  // --- NTLM ---
  const n1 = await ntlm.OPS[0].func(F.t1);
  t.has('ntlm type1', n1, 'Type 1 NEGOTIATE');
  t.has('ntlm type1 flag unicode', n1, 'NEGOTIATE_UNICODE');
  const n2 = await ntlm.OPS[0].func(F.t2);
  t.has('ntlm type2', n2, 'Type 2 CHALLENGE');
  t.has('ntlm type2 challenge', n2, '0123456789abcdef');
  t.has('ntlm type2 av dns computer', n2, 'dc01.corp.local');
  t.has('ntlm type2 av timestamp', n2, /20\d\d-/);
  const n3 = await ntlm.OPS[0].func(F.t3, F.t2);
  t.has('ntlm type3 user', n3, /alice/);
  t.has('ntlm type3 workstation', n3, 'WS01');
  t.has('ntlm type3 ntlmv2', n3, /NTLMv2/);
  t.eq('ntlm NetNTLMv2 hash', n3.includes(NTLMV2_HASH), true);
  const n3v1 = await ntlm.OPS[0].func(F.t3v1, '0123456789abcdef');
  t.has('ntlm type3 v1', n3v1, /NTLMv1/);
  t.has('ntlm NetNTLMv1 hash', n3v1, /bob::CORP:/);
  // header value form
  const nHdr = await ntlm.OPS[0].func('NTLM ' + F.t1);
  t.has('ntlm header value form', nHdr, 'Type 1 NEGOTIATE');

  // --- Kerberos ---
  const as = await krb.OPS[0].func(F.asrep);
  t.has('kerberos as-rep', as, 'AS-REP');
  t.has('kerberos as-rep client', as, 'alice@CORP.LOCAL');
  t.eq('kerberos as-rep hash', as.includes(ASREP_HASH), true);
  const tgs = await krb.OPS[0].func(F.tgsrep);
  t.has('kerberos tgs-rep', tgs, 'TGS-REP');
  t.has('kerberos tgs-rep spn', tgs, 'MSSQLSvc/db.corp.local:1433');
  t.eq('kerberos tgs hash', tgs.includes(TGS_HASH), true);
  const er = await krb.OPS[0].func(F.krberr);
  t.has('kerberos error', er, 'KRB-ERROR');
  t.has('kerberos error code', er, 'KDC_ERR_PREAUTH_REQUIRED');

  // ccache
  const cc = await krb.OPS[1].func(F.ccache);
  t.has('ccache default principal', cc, 'alice@CORP.LOCAL');
  t.has('ccache server', cc, 'krbtgt/CORP.LOCAL@CORP.LOCAL');
  t.has('ccache etype', cc, /aes256/);
  t.has('ccache keys shown by default (nothing hidden)', cc, '2222222222');
  const ccKeys = await krb.OPS[1].func(F.ccache, true);
  t.has('ccache keys shown with param', ccKeys, '2222222222');

  // keytab
  const kt = await krb.OPS[2].func(F.keytab);
  t.has('keytab principal', kt, 'alice@CORP.LOCAL');
  t.has('keytab etype', kt, /aes256/);
  t.ok('keytab key shown (nothing hidden)', !/\bhidden\b/.test(kt));

  // --- SPNEGO (self-wrapped NTLM Type 1) ---
  const ntlmOid = Buffer.from([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a]); // 12
  const seqof = Buffer.concat([Buffer.from([0x30, ntlmOid.length]), ntlmOid]); // 14
  const mechTypes = Buffer.concat([Buffer.from([0xa0, seqof.length]), seqof]); // 16
  const innerSeq = Buffer.concat([Buffer.from([0x30, mechTypes.length]), mechTypes]); // 18
  const negInit = Buffer.concat([Buffer.from([0xa0, innerSeq.length]), innerSeq]); // 20
  const spnegoOid = Buffer.from([0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02]); // 8
  const gssBody = Buffer.concat([spnegoOid, negInit]); // 28
  const spToken = Buffer.concat([Buffer.from([0x60, gssBody.length]), gssBody]);
  const sp = await ntlm.OPS[1].func(spToken.toString('base64'));
  t.has('spnego parses', sp, /SPNEGO|NegTokenInit/);
  t.has('spnego mechtype ntlmssp', sp, /NTLMSSP/);

  // --- QA regressions: protocol-weakness findings (M14) ---
  const fv1 = await ntlm.VIEWERS.find((v) => v.id === 'ntlm').parse(Buffer.from(F.t3v1, 'base64'), null, {});
  t.ok('M14 ntlmv1 response finding', fv1.findings.some((f) => f.title === 'NTLMv1 response' && f.severity === 'high'));
  t.ok('M14 ntlmv1 signing missing', fv1.findings.some((f) => f.title === 'Signing not negotiated'));
  const fv2 = await ntlm.VIEWERS.find((v) => v.id === 'ntlm').parse(Buffer.from(F.t3, 'base64'), null, {});
  t.ok('M14 ntlmv2 no v1 finding', !fv2.findings.some((f) => f.title === 'NTLMv1 response'));
  // LM response present: v1 message with a distinct non-zero LM response
  const lmMsg = Buffer.from(F.t3v1, 'base64');
  const lmOff = lmMsg.readUInt32LE(16);
  for (let i = 0; i < 24; i++) lmMsg[lmOff + i] = (i * 7 + 1) & 0xff;
  const flm = await ntlm.VIEWERS.find((v) => v.id === 'ntlm').parse(new Uint8Array(lmMsg), null, {});
  t.ok('M14 LM response present', flm.findings.some((f) => f.title === 'LM response present'));
  const fas = await krb.VIEWERS.find((v) => v.id === 'kerberos').parse(Buffer.from(F.asrep, 'base64'), null, {});
  t.ok('M14 rc4 etype in AS-REP', fas.findings.some((f) => f.title === 'RC4-HMAC encryption type in use'));
  // hand-built AS-REQ without PA-DATA, etypes rc4-hmac(23) first then aes256(18), des-cbc-md5(3)
  const der = (tag, ...parts) => { const body = Buffer.concat(parts.map((x) => Buffer.from(x))); const len = body.length < 128 ? [body.length] : [0x81, body.length]; return Buffer.concat([Buffer.from([tag, ...len]), body]); };
  const int = (n) => der(0x02, [n]);
  const gs = (str) => der(0x1b, Buffer.from(str));
  const princ = (type, ...names) => der(0x30, der(0xa0, int(type)), der(0xa1, der(0x30, ...names.map(gs))));
  const body = der(0x30, der(0xa0, der(0x03, [0, 0x40, 0x81, 0, 0x10])), der(0xa1, princ(1, 'bob')), der(0xa2, gs('CORP.LOCAL')), der(0xa3, princ(2, 'krbtgt', 'CORP.LOCAL')), der(0xa5, der(0x18, Buffer.from('20370913024805Z'))), der(0xa7, int(5)), der(0xa8, der(0x30, int(23), int(18), int(3))));
  const asreq = der(0x6a, der(0x30, der(0xa1, int(5)), der(0xa2, int(10)), der(0xa4, body)));
  const fq = await krb.VIEWERS.find((v) => v.id === 'kerberos').parse(new Uint8Array(asreq), null, {});
  t.ok('M14 AS-REQ parsed', fq.ok && /AS-REQ/.test(JSON.stringify(fq.summary)), JSON.stringify(fq.warnings));
  t.ok('M14 AS-REQ without preauth', fq.findings.some((f) => f.title === 'AS-REQ without pre-authentication'));
  t.ok('M14 RC4 offered first', fq.findings.some((f) => f.title === 'RC4-HMAC offered first'));
  t.ok('M14 DES offered', fq.findings.some((f) => f.title === 'DES etypes offered'));
  const det = await reg.detectAll(asreq.toString('base64'));
  t.eq('AS-REQ detected', det[0] && det[0].viewer.id, 'kerberos');
  // keytab with an RC4 entry (etype 23): patch the aes256 fixture's etype field
  const kt23 = Buffer.from(F.keytab, 'base64');
  const etOff = kt23.indexOf(Buffer.from([0x00, 0x12, 0x00, 0x20]));
  kt23.writeUInt16BE(23, etOff);
  const fkt = await krb.VIEWERS.find((v) => v.id === 'keytab').parse(new Uint8Array(kt23), null, {});
  t.ok('M14 keytab rc4 finding', fkt.findings.some((f) => f.title === 'RC4-HMAC encryption type in use'));
  // m20: truncated keytab / ccache
  for (const n of [2, 3, 4]) {
    const r = await krb.VIEWERS.find((v) => v.id === 'keytab').parse(new Uint8Array(Buffer.from(F.keytab, 'base64').subarray(0, n)), null, {});
    t.ok('m20 keytab truncated to ' + n + ' warns', !r.ok && r.warnings.some((w) => /Truncated keytab/.test(w)));
    const c = await krb.VIEWERS.find((v) => v.id === 'kerberos-ccache').parse(new Uint8Array(Buffer.from(F.ccache, 'base64').subarray(0, n)), null, {});
    t.ok('m20 ccache truncated to ' + n + ' warns', !c.ok && c.warnings.some((w) => /Truncated ccache|Not an MIT/.test(w)));
  }

  // --- registry wiring (informational: parent adds LOADERS) ---
  const ids = (await reg.listViewers()).map((v) => v.id);
  const wired = ['nrbf', 'viewstate', 'ntlm', 'spnego', 'kerberos', 'kerberos-ccache', 'keytab'].filter((id) => ids.includes(id));
  if (wired.length) {
    const det = await reg.detectAll(F.t2);
    t.ok('detectAll ranks ntlm for type2', det.some((d) => d.viewer.id === 'ntlm'));
  } else {
    console.log('  (windowsAuth viewers not yet in registry LOADERS; skipping detectAll wiring check)');
  }
}
