// Correctness tests for networking parsers + TLS/SSH fingerprints.
// Loads the lib exactly as the UI does (applyOperation with named params) via Vite SSR.
// Ground truth:
//  - JA3 string + MD5: canonical example from salesforce/ja3 README.
//  - JA4 fingerprint: worked example from FoxIO-LLC/ja4 technical_details/JA4.md.
//  - HASSH: MD5 matched against an independent computation of hasshAlgorithms.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import { md5 } from '@noble/hashes/legacy.js';
import { bytesToHex } from '@noble/hashes/utils.js';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { applyOperation } = mod;

let pass = 0, fail = 0;
const fails = [];
function check(name, got, expected) {
  const g = String(got), e = String(expected);
  if (g === e) pass++;
  else { fail++; fails.push(name); console.log(`FAIL ${name}\n   expected: ${e}\n   got:      ${g}`); }
}
function checkTrue(name, cond, detail = '') {
  if (cond) pass++; else { fail++; fails.push(name); console.log(`FAIL ${name} ${detail}`); }
}
function checkIncludes(name, haystack, needle) {
  if (String(haystack).includes(needle)) pass++;
  else { fail++; fails.push(name); console.log(`FAIL ${name}\n   want substring: ${needle}\n   in: ${haystack}`); }
}
const run = (id, input, params = {}) => applyOperation(id, input, params);

// ----- byte builder for TLS/SSH wire vectors -----
class B {
  constructor() { this.a = []; }
  u8(v) { this.a.push(v & 0xff); return this; }
  u16(v) { this.a.push((v >> 8) & 0xff, v & 0xff); return this; }
  u24(v) { this.a.push((v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff); return this; }
  u32(v) { this.a.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff); return this; }
  bytes(arr) { for (const x of arr) this.a.push(x & 0xff); return this; }
  str(s) { for (let i = 0; i < s.length; i++) this.a.push(s.charCodeAt(i)); return this; }
  len() { return this.a.length; }
  hex() { return this.a.map(x => x.toString(16).padStart(2, '0')).join(''); }
  arr() { return this.a.slice(); }
}
const ext = (type, data) => { const b = new B(); b.u16(type).u16(data.length).bytes(data); return b.arr(); };

function clientHello(version, ciphers, exts) {
  const body = new B();
  body.u16(version).bytes(new Array(32).fill(0)).u8(0).u16(ciphers.length * 2);
  for (const c of ciphers) body.u16(c);
  body.u8(1).u8(0).u16(exts.length).bytes(exts);
  const hs = new B(); hs.u8(0x01).u24(body.len()).bytes(body.arr());
  return hs.hex();
}
function serverHello(version, cipher, exts) {
  const body = new B();
  body.u16(version).bytes(new Array(32).fill(0)).u8(0).u16(cipher).u8(0).u16(exts.length).bytes(exts);
  const hs = new B(); hs.u8(0x02).u24(body.len()).bytes(body.arr());
  return hs.hex();
}

// ======================= JA3 (canonical vector) =======================
// salesforce/ja3 README:
//   769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0
//   --> ada70206e40642a3e4461f35503241d5
{
  const ciphers = [0x002f, 0x0035, 0x0005, 0x000a, 0xc009, 0xc00a, 0xc013, 0xc014, 0x0032, 0x0038, 0x0013, 0x0004];
  const exts = [];
  exts.push(...ext(0x0000, []));
  { const g = new B(); g.u16(6).u16(23).u16(24).u16(25); exts.push(...ext(0x000a, g.arr())); }
  { const p = new B(); p.u8(1).u8(0); exts.push(...ext(0x000b, p.arr())); }
  const hello = clientHello(0x0301, ciphers, exts);
  const out = await run('ja3', hello);
  checkIncludes('JA3 string (salesforce canonical)', out, '769,47-53-5-10-49161-49162-49171-49172-50-56-19-4,0-10-11,23-24-25,0');
  checkIncludes('JA3 MD5 (salesforce canonical)', out, 'ada70206e40642a3e4461f35503241d5');
  // Record-wrapped input must also work.
  const rec = new B(); rec.u8(0x16).u16(0x0301).u16(hello.length / 2).bytes(hello.match(/../g).map(h => parseInt(h, 16)));
  checkIncludes('JA3 accepts TLS record wrapper', await run('ja3', rec.hex()), 'ada70206e40642a3e4461f35503241d5');
}

// ======================= JA4 (FoxIO worked example) =======================
// t13d1516h2_8daaf6152771_e5627efa2ab1
{
  const ciphers = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];
  const exts = [];
  exts.push(...ext(0x001b, []));
  exts.push(...ext(0x0000, []));
  exts.push(...ext(0x0033, []));
  { const a = new B(); a.u16(3).u8(2).str('h2'); exts.push(...ext(0x0010, a.arr())); }
  exts.push(...ext(0x4469, []));
  exts.push(...ext(0x0017, []));
  exts.push(...ext(0x002d, []));
  { const s = new B(); const sa = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]; s.u16(sa.length * 2); for (const x of sa) s.u16(x); exts.push(...ext(0x000d, s.arr())); }
  exts.push(...ext(0x0005, []));
  exts.push(...ext(0x0023, []));
  exts.push(...ext(0x0012, []));
  { const v = new B(); v.u8(4).u16(0x0304).u16(0x0303); exts.push(...ext(0x002b, v.arr())); }
  exts.push(...ext(0xff01, []));
  exts.push(...ext(0x000b, []));
  exts.push(...ext(0x000a, []));
  exts.push(...ext(0x0015, []));
  const hello = clientHello(0x0303, ciphers, exts);
  const out = await run('ja4', hello);
  checkIncludes('JA4 full fingerprint (FoxIO worked example)', out, 't13d1516h2_8daaf6152771_e5627efa2ab1');
}

// JA4_a cipher/extension counts and SNI/ALPN indicators (no-SNI, no-ALPN edge).
{
  const ciphers = [0x1301, 0x1302]; // 2 ciphers
  const exts = [];
  { const v = new B(); v.u8(2).u16(0x0304); exts.push(...ext(0x002b, v.arr())); } // supported_versions -> 13
  exts.push(...ext(0x000a, [])); // one more ext (no SNI, no ALPN)
  const out = await run('ja4', clientHello(0x0303, ciphers, exts));
  checkIncludes('JA4_a no-SNI indicator "i" and counts t13i0202', out, 't13i0202');
  checkIncludes('JA4 no-ALPN -> 00 suffix on JA4_a', out, 't13i020200');
}

// GREASE values are ignored (JA3 + JA4).
{
  const ciphers = [0x0a0a, 0x002f, 0x0035]; // 0x0a0a is GREASE
  const exts = [];
  exts.push(...ext(0x1a1a, [])); // GREASE extension
  exts.push(...ext(0x0017, []));
  const j3 = await run('ja3', clientHello(0x0301, ciphers, exts));
  checkIncludes('JA3 drops GREASE cipher', j3, '769,47-53,23,,');
  const j4 = await run('ja4', clientHello(0x0303, ciphers, exts));
  // 2 non-GREASE ciphers, 1 non-GREASE extension, no SNI, no ALPN; legacy version 0x0303 -> 12
  checkIncludes('JA4 counts exclude GREASE (02 ciphers, 01 ext)', j4, 't12i020100');
}

// ======================= JA3S / JA4S (ServerHello) =======================
{
  const exts = [];
  exts.push(...ext(0x002b, [0x03, 0x04])); // server supported_versions = single value
  exts.push(...ext(0x0033, []));
  const sh = serverHello(0x0303, 0xc030, exts);
  const j3s = await run('ja3s', sh);
  checkIncludes('JA3S string (version 771, cipher 49200, exts 43-51)', j3s, '771,49200,43-51');
  const j4s = await run('ja4s', sh);
  checkIncludes('JA4S format t130200_c030 (ver 13, 2 exts, no ALPN, chosen c030)', j4s, 't130200_c030_');
}

// ======================= HASSH / HASSHServer =======================
{
  const kex = 'curve25519-sha256,ecdh-sha2-nistp256';
  const encC2S = 'chacha20-poly1305@openssh.com,aes256-gcm@openssh.com';
  const encS2C = 'aes128-ctr,aes256-ctr';
  const macC2S = 'umac-64-etm@openssh.com,hmac-sha2-256';
  const macS2C = 'hmac-sha2-512';
  const compC2S = 'none,zlib@openssh.com';
  const compS2C = 'none';
  const b = new B();
  b.u8(0x14).bytes(new Array(16).fill(0xab));
  const nl = (s) => { b.u32(s.length); b.str(s); };
  nl(kex); nl('rsa-sha2-512,ssh-ed25519'); nl(encC2S); nl(encS2C); nl(macC2S); nl(macS2C); nl(compC2S); nl(compS2C);
  nl(''); nl(''); b.u8(0).u32(0);
  const kexHex = b.hex();
  const enc = new TextEncoder();
  const expC = bytesToHex(md5(enc.encode(`${kex};${encC2S};${macC2S};${compC2S}`)));
  const expS = bytesToHex(md5(enc.encode(`${kex};${encS2C};${macS2C};${compS2C}`)));
  const hc = await run('hassh', kexHex);
  checkIncludes('HASSH algorithms string', hc, `${kex};${encC2S};${macC2S};${compC2S}`);
  checkIncludes('HASSH MD5 matches independent computation', hc, expC);
  const hs = await run('hassh_server', kexHex);
  checkIncludes('HASSHServer MD5 matches independent computation', hs, expS);
  // framed packet (uint32 length + padding_length prefix) must also parse
  const framed = new B(); framed.u32(b.len() + 1).u8(0).bytes(b.arr());
  checkIncludes('HASSH accepts binary-packet framing', await run('hassh', framed.hex()), expC);
}

// ======================= IPv4 parse =======================
{
  const out = await run('ipv4_parse', '192.168.0.104');
  checkIncludes('IPv4 integer', out, '3232235624');
  checkIncludes('IPv4 class C', out, 'Class        : C');
  checkIncludes('IPv4 private', out, 'Is private   : true');
  checkIncludes('IPv4 reverse DNS', out, '104.0.168.192.in-addr.arpa');
  checkIncludes('IPv4 binary', out, '11000000.10101000.00000000.01101000');
  checkIncludes('IPv4 loopback detect', await run('ipv4_parse', '127.0.0.1'), 'Is loopback  : true');
  checkIncludes('IPv4 rejects bad input', await run('ipv4_parse', '999.1.1.1'), 'not a valid IPv4');
}

// ======================= IPv6 parse =======================
{
  const out = await run('ipv6_parse', '2001:db8::1');
  checkIncludes('IPv6 expanded', out, '2001:0db8:0000:0000:0000:0000:0000:0001');
  checkIncludes('IPv6 compressed', out, '2001:db8::1');
  checkIncludes('IPv6 reverse DNS', out, '.ip6.arpa');
  const ula = await run('ipv6_parse', 'fd00::1');
  checkIncludes('IPv6 ULA classification', ula, 'unique local');
  const ll = await run('ipv6_parse', 'fe80::1');
  checkIncludes('IPv6 link-local classification', ll, 'link-local');
  const mapped = await run('ipv6_parse', '::ffff:192.168.0.1');
  checkIncludes('IPv6 embedded IPv4', mapped, 'Embedded IPv4 : 192.168.0.1');
}

// ======================= Change IP format (both-way round-trips) =======================
{
  check('IPv4 -> integer', (await run('change_ip_format', '192.168.0.1', { ipOutputFormat: 'integer' })).trim(), '3232235521');
  check('integer -> IPv4', (await run('change_ip_format', '3232235521', { ipOutputFormat: 'dotted', ipInputFormat: 'integer' })).trim(), '192.168.0.1');
  check('IPv4 -> hex', (await run('change_ip_format', '192.168.0.1', { ipOutputFormat: 'hex' })).trim(), '0xc0a80001');
  check('hex -> IPv4', (await run('change_ip_format', '0xc0a80001', { ipOutputFormat: 'dotted', ipInputFormat: 'hex' })).trim(), '192.168.0.1');
  check('IPv4 -> binary', (await run('change_ip_format', '192.168.0.1', { ipOutputFormat: 'binary' })).trim(), '11000000101010000000000000000001');
  check('binary -> IPv4', (await run('change_ip_format', '11000000101010000000000000000001', { ipOutputFormat: 'dotted', ipInputFormat: 'binary' })).trim(), '192.168.0.1');
  check('IPv4 -> octal', (await run('change_ip_format', '192.168.0.1', { ipOutputFormat: 'octal' })).trim(), '0o30052000001');
  check('octal -> IPv4', (await run('change_ip_format', '0o30052000001', { ipOutputFormat: 'dotted', ipInputFormat: 'octal' })).trim(), '192.168.0.1');
  // full round-trip across every format pair
  for (const fmt of ['integer', 'hex', 'octal', 'binary']) {
    const enc = (await run('change_ip_format', '10.20.30.40', { ipOutputFormat: fmt })).trim();
    const dec = (await run('change_ip_format', enc, { ipOutputFormat: 'dotted', ipInputFormat: fmt })).trim();
    check(`round-trip dotted<->${fmt}`, dec, '10.20.30.40');
  }
  // IPv6 <-> hex round-trip
  const v6hex = (await run('change_ip_format', '2001:db8::1', { ipOutputFormat: 'hex', ipInputFormat: 'ipv6' })).trim();
  check('IPv6 -> hex', v6hex, '0x20010db8000000000000000000000001');
  check('hex -> IPv6', (await run('change_ip_format', v6hex, { ipOutputFormat: 'ipv6', ipInputFormat: 'hex' })).trim(), '2001:db8::1');
}

// ======================= Parse IP Range / CIDR =======================
{
  const exp = await run('ip_cidr_parse', '192.168.1.0/30', { ipRangeOutput: 'expand', ipExpandLimit: 16 });
  const lines = exp.trim().split('\n');
  check('/30 expands to 4 addresses', lines.length, '4');
  check('/30 first address', lines[0], '192.168.1.0');
  check('/30 last address', lines[3], '192.168.1.3');
  const sum = await run('ip_cidr_parse', '10.0.0.0/8', { ipRangeOutput: 'summary' });
  checkIncludes('/8 total addresses', sum, '16777216');
  checkIncludes('/8 netmask', sum, '255.0.0.0');
  checkIncludes('/8 broadcast', sum, '10.255.255.255');
  const rangeSum = await run('ip_cidr_parse', '192.168.0.1-192.168.0.10', { ipRangeOutput: 'summary' });
  checkIncludes('start-end range count', rangeSum, 'Total addresses  : 10');
  const v6 = await run('ip_cidr_parse', '2001:db8::/126', { ipRangeOutput: 'expand', ipExpandLimit: 16 });
  check('IPv6 /126 expands to 4', v6.trim().split('\n').length, '4');
  // default params (omitted) exercise defaults -> summary
  checkIncludes('CIDR default output is summary', await run('ip_cidr_parse', '192.168.1.0/30', {}), 'Network / first');
}

// ======================= Group IPs =======================
{
  const out = await run('group_ips', '10.0.0.1 10.0.1.5 192.168.1.9 10.0.0.250', { groupPrefix: 24 });
  checkIncludes('group /24 bucket 10.0.0.0', out, '10.0.0.0/24  (2)');
  checkIncludes('group /24 bucket 10.0.1.0', out, '10.0.1.0/24  (1)');
  checkIncludes('group /24 bucket 192.168.1.0', out, '192.168.1.0/24  (1)');
  const out16 = await run('group_ips', '10.0.0.1\n10.1.0.1\n10.0.5.5', { groupPrefix: 16 });
  checkIncludes('group /16 bucket', out16, '10.0.0.0/16  (2)');
}

// ======================= Parse URI =======================
{
  const out = await run('parse_uri', 'https://user:pw@host.example.com:8443/a/b?x=1&y=two#frag');
  checkIncludes('URI scheme', out, 'Scheme     : https');
  checkIncludes('URI host', out, 'Host       : host.example.com');
  checkIncludes('URI port', out, 'Port       : 8443');
  checkIncludes('URI user', out, '  User     : user');
  checkIncludes('URI password', out, '  Password : pw');
  checkIncludes('URI path', out, 'Path       : /a/b');
  checkIncludes('URI query param x', out, '  x        : 1');
  checkIncludes('URI query param y', out, '  y        : two');
  checkIncludes('URI fragment', out, 'Fragment   : frag');
  // non-http scheme (alignment-independent: assert content, not padding)
  checkIncludes('URI mailto scheme', await run('parse_uri', 'mailto:a@b.com?subject=hi'), ': mailto');
  // IPv6 literal host with port
  const v6uri = await run('parse_uri', 'http://[::1]:8080/x');
  checkIncludes('URI IPv6 literal host', v6uri, ': ::1');
  checkIncludes('URI IPv6 literal port', v6uri, ': 8080');
}

// ======================= Packet headers =======================
{
  const eth = await run('parse_ethernet', 'ffffffffffffaabbccddeeff0800');
  checkIncludes('Ethernet dst broadcast MAC', eth, 'ff:ff:ff:ff:ff:ff');
  checkIncludes('Ethernet src MAC', eth, 'aa:bb:cc:dd:ee:ff');
  checkIncludes('Ethernet ethertype IPv4', eth, '0x0800 (IPv4)');
  checkIncludes('Ethernet broadcast flag', eth, 'Dst is broadcast : true');

  const ip = await run('parse_ipv4_packet', '4500003c1c4640004006b1e6c0a80068c0a80001');
  checkIncludes('IPv4 pkt version', ip, 'Version         : 4');
  checkIncludes('IPv4 pkt total length', ip, 'Total length    : 60');
  checkIncludes('IPv4 pkt DF flag', ip, 'DF');
  checkIncludes('IPv4 pkt TTL', ip, 'TTL             : 64');
  checkIncludes('IPv4 pkt protocol TCP', ip, 'Protocol        : 6 (TCP)');
  checkIncludes('IPv4 pkt source', ip, 'Source          : 192.168.0.104');
  checkIncludes('IPv4 pkt destination', ip, 'Destination     : 192.168.0.1');

  const tcp = await run('parse_tcp', '04d2005000000001000000005002200000000000');
  checkIncludes('TCP src port', tcp, 'Source port      : 1234');
  checkIncludes('TCP dst port', tcp, 'Destination port : 80');
  checkIncludes('TCP seq', tcp, 'Sequence number  : 1');
  checkIncludes('TCP SYN flag', tcp, 'SYN');
  checkIncludes('TCP window', tcp, 'Window size      : 8192');

  const udp = await run('parse_udp', '04d20035001c0000');
  checkIncludes('UDP src port', udp, 'Source port      : 1234');
  checkIncludes('UDP dst port (DNS)', udp, 'Destination port : 53');
  checkIncludes('UDP length', udp, 'Length           : 28');
}

// ======================= Error handling (clear, no crash) =======================
{
  checkIncludes('parse_tcp truncated -> clear error', await run('parse_tcp', 'abcd').catch(e => e.message), 'truncated');
  checkIncludes('ja3 bad hex -> clear error', await run('ja3', 'nothex').catch(e => e.message), 'hex');
}

console.log(`\nnetworking.test.mjs: ${pass} passed, ${fail} failed`);
if (fails.length) console.log('Failed:', fails.join(', '));
await server.close();
process.exit(fail > 0 ? 1 : 0);
