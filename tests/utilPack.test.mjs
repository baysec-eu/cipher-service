// Analyst utilities pack: code pages, mojibake, timestamps, number theory.
// Fixtures were produced by independent references (Python codecs, ftfy, datetime, sympy)
// and are embedded here. Run: node tests/utilPack.test.mjs
import * as CP from '../src/lib/utilpack/codepages.js';
import * as TS from '../src/lib/utilpack/timestamps.js';
import * as NT from '../src/lib/utilpack/numberTheory.js';
import { OPS, PARAMS } from '../src/lib/utilpack/index.js';
import { readFileSync } from 'fs';
const FIX = JSON.parse(readFileSync(new URL('./utilPack.fixtures.json', import.meta.url), 'utf8'));

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) { ok(name, got === want, got === want ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(String(got)).slice(0, 300)}`); }
const hex = (b) => Buffer.from(b).toString('hex');
const B = BigInt;
const first = (x) => String(x).split('\n')[0];

// ---------------------------------------------------------------------------
// catalogue contract
// ---------------------------------------------------------------------------
{
  const ids = new Set();
  for (const op of OPS) {
    ok('op has id/name/func ' + op.id, op.id && op.name && typeof op.func === 'function');
    ok('op id unique ' + op.id, !ids.has(op.id)); ids.add(op.id);
    for (const p of op.params || []) ok(`param ${p} defined for ${op.id}`, !!PARAMS[p]);
    const r = op.func('');
    ok('empty input gives a string ' + op.id, typeof r === 'string');
  }
  for (const [k, v] of Object.entries(PARAMS)) ok('param shape ' + k, k.startsWith('util') && v.type && v.label && v.description !== undefined && 'default' in v);
}

// ---------------------------------------------------------------------------
// code pages: Python codec reference values
// ---------------------------------------------------------------------------
const PY_MB = {
  shift_jis: ['日本語のテキストです。カタカナとひらがな、ＡＢＣ123 ｶﾀｶﾅ', '93fa967b8cea82cc8365834c8358836782c582b78142834a835e834a836982c682d082e782aa82c8814182608261826231323320b6c0b6c5'],
  'euc-jp': ['日本語のテキストです。東京都千代田区', 'c6fccbdcb8eca4cea5c6a5ada5b9a5c8a4c7a4b9a1a3c5ecb5fec5d4c0e9c2e5c5c4b6e8'],
  'iso-2022-jp': ['日本語のテキスト ABC 東京', '1b2442467c4b5c386c244e2546252d253925481b284220414243201b2442456c357e1b2842'],
  gbk: ['中华人民共和国 简体中文测试，標點', 'd6d0bbaac8cbc3f1b9b2bacdb9fa20bcf2cce5d6d0cec4b2e2cad4a3ac98cbfc63'],
  big5: ['中華民國 繁體中文測試，臺灣', 'a4a4b5d8a5c1b0ea20c163c5e9a4a4a4e5b4fab8d5a141bb4fc657'],
  'utf-7': ['Hi Mom -☺-! A≢Α. 日本語 +1 ~\\ tab\there', '4869204d6f6d202d2b4a6a6f2d2d2120412b496d49446b512e202b5a65566e4c497165202b2d31202b414834415841207461620968657265'],
  'utf-16le': ['Zażółć 😀 中', '5a0061007c01f3004201070120003dd800de20002d4e'],
  'utf-16be': ['Zażółć 😀 中', '005a0061017c00f3014201070020d83dde0000204e2d'],
};
for (const [enc, [text, h]] of Object.entries(PY_MB)) {
  eq(`decode ${enc} matches Python`, CP.decodeBytes(Uint8Array.from(Buffer.from(h, 'hex')), enc), text);
  eq(`encode ${enc} byte-exact with Python`, hex(CP.encodeText(text, enc).bytes), h);
}
const PY_UTF7 = [[' @/XY\t0=(X', '20402f585909303d2858'], ['\\cZ][Y"Z\n]X\'1!..', '2b4146772d635a5d5b59225a0a5d582731212e2e'], ["0('.~", '3028272e2b4148342d'],
  ['日*_(_=&"😀-ż日"', '2b5a65552a5f285f3d26222b3244336541412d2d2b4158786c355122'], ['{;ł^%)Y1|[+€; {[', '7b3b2b4155495e252959317c5b2b2d2b494b773b207b5b'],
  ['😀*;ż<){(_YZ$`ż:YXł', '2b3244336541412a3b2b4158773c297b285f595a24602b4158773a59582b4155492d']];
for (const [t, h] of PY_UTF7) { eq('utf-7 encode ' + JSON.stringify(t), hex(CP.encodeText(t, 'utf-7').bytes), h); eq('utf-7 decode ' + JSON.stringify(t), CP.decodeBytes(Uint8Array.from(Buffer.from(h, 'hex')), 'utf-7'), t); }

// single-byte: spot values from Python codecs (cp037/500/1047/1140/437/850/852, 8859-1/-9/-16, cp1252)
const SB = [['ibm037', 'c1c2f0f14a5f', 'AB01¢¬'], ['ibm1047', 'adbd5f25', '[]^\n'], ['ibm1047-unix', 'adbd5f15', '[]^\n'], ['ibm500', '4a5a5fbb', '[]^|'], ['ibm1140', '9f', '€'],
  ['cp437', 'b0c9cdbbe1', '░╔═╗ß'], ['cp850', '9da9b8', 'Ø®©'], ['cp852', 'a5a4bea8', 'ąĄżĘ'], ['iso-8859-1', '80a4', '\u0080¤'], ['iso-8859-9', 'd0fd', 'Ğı'],
  ['iso-8859-16', 'a4a5aa', '€„Ș'], ['windows-1252', '80819f', '€\u0081Ÿ'], ['windows-1250', 'b9bf9c', 'ążś'], ['koi8-r', 'f0d2c9d7c5d4', 'Привет']];
for (const [enc, h, want] of SB) {
  eq(`decode ${enc} ${h}`, CP.decodeBytes(Uint8Array.from(Buffer.from(h, 'hex')), enc), want);
  eq(`encode ${enc} ${JSON.stringify(want)}`, hex(CP.encodeText(want, enc).bytes), h);
}
// every byte of every table-backed code page round-trips
for (const enc of ['ibm037', 'ibm500', 'ibm1047', 'ibm1140', 'cp437', 'cp850', 'cp852', 'iso-8859-1', 'iso-8859-9', 'windows-1252', 'windows-1250', 'koi8-u', 'macintosh']) {
  const all = Uint8Array.from([...Array(256).keys()]);
  const s = CP.decodeBytes(all, enc);
  const back = CP.encodeText(s, enc, 'replace');
  ok(`all 256 bytes round-trip ${enc}`, back.unmappable.length === 0 && hex(back.bytes) === hex(all), `unmappable=${back.unmappable.length}`);
}
// GB18030 four-byte (supplementary plane) and unmappable handling
eq('gb18030 encode U+20000', hex(CP.encodeText('𠀀', 'gb18030').bytes), '95328236');
eq('gb18030 decode U+20000', CP.decodeBytes(Uint8Array.from([0x95, 0x32, 0x82, 0x36]), 'gb18030'), '𠀀');
ok('unmappable reports error', CP.encodeTextOp('Zażółć 中', 'windows-1250').startsWith('Error:'));
eq('unmappable replace', CP.encodeTextOp('a中b', 'windows-1250', 'replace', 'latin1'), 'a?b');
eq('unmappable entity', CP.encodeTextOp('a中', 'iso-8859-2', 'entity', 'latin1'), 'a&#20013;');
eq('decode op hex input', CP.decodeTextOp('5a61bea28886', 'cp852', 'hex'), 'Zażółć');
eq('encode op base64', CP.encodeTextOp('Hello', 'ibm037', 'error', 'base64'), Buffer.from([0xc8, 0x85, 0x93, 0x93, 0x96]).toString('base64'));
ok('unknown encoding error', CP.decodeTextOp('00', 'nope').startsWith('Error: unknown encoding'));

// brute force ranks the real encoding first
{
  const cases = [['Zażółć gęślą jaźń, to jest test', 'iso-8859-2'], ['Zażółć gęślą jaźń, to jest test', 'windows-1250'], ['Zażółć gęślą jaźń, to jest test', 'cp852'],
    ['Привет, как дела? Это тест.', 'windows-1251'], ['Привет, как дела? Это тест.', 'koi8-r'], ['日本語のテキストです。', 'shift_jis'], ['Grüße aus München', 'utf-16le'], ['Zażółć gęślą jaźń', 'utf-8']];
  for (const [text, enc] of cases) {
    const bytes = CP.encodeText(text, enc).bytes;
    const r = CP.bruteForceEncodings(bytes);
    ok(`brute force top candidate for ${enc}`, r[0].text === text, `top=${r[0].encodings.join(',')} ${JSON.stringify(r[0].text).slice(0, 50)}`);
  }
}

// mojibake: cases verified against ftfy 6.3.1 (ftfy also repairs the 1252/1250/8859-1 ones; the CP850/852/1251 ones it leaves broken)
{
  const M = [
    ['ZaÅ¼Ã³Å‚Ä‡', 'Zażółć', ['windows-1252']],
    ['ZaÃ…Â¼ÃƒÂ³Ã…â€šÃ„â€¡ gÃ„â„¢Ã…â€ºlÃ„â€¦ jaÃ…ÂºÃ…â€ž', 'Zażółć gęślą jaźń', ['windows-1252', 'windows-1252']],
    ['Za┼╝├│┼é─ç g─Ö┼øl─à ja┼║┼ä', 'Zażółć gęślą jaźń', ['cp850']],
    ['C\'est d├⌐j├á l\'├⌐t├⌐', 'C\'est déjà l\'été', ['cp437']],
    ['GrĂĽĂźe aus MĂĽnchen', 'Grüße aus München', ['windows-1250']],
    ['РџСЂРёРІРµС‚, РєР°Рє РґРµР»Р°?', 'Привет, как дела?', ['windows-1251']],
    ['Smart â€œquotesâ€\u009d and â€” dashesâ€¦', 'Smart “quotes” and — dashes…', ['windows-1252']],
    ['Poprawne: Zażółć. Zepsute: ZaÅ¼Ã³Å‚Ä‡', 'Poprawne: Zażółć. Zepsute: Zażółć', ['windows-1252']],
  ];
  for (const [bad, good, chain] of M) {
    const r = CP.fixMojibake(bad);
    eq('mojibake ' + good, r.text, good);
    eq('mojibake chain ' + good, r.steps.map((s) => s.codepage).join(' > '), chain.join(' > '));
  }
  // triple encoding generated here
  let s = 'Dziękuję – „cudzysłów”';
  for (let i = 0; i < 3; i++) s = CP.decodeBytes(new TextEncoder().encode(s), 'windows-1252');
  const r3 = CP.fixMojibake(s);
  eq('triple mojibake', r3.text, 'Dziękuję – „cudzysłów”');
  eq('triple mojibake layers', r3.steps.length, 3);
  for (const clean of ['Zażółć gęślą jaźń', 'Привет, как дела?', 'Příliš žluťoučký kůň', 'naïve café résumé', 'Price: 10 € or £8', 'Ã la carte is fine?'])
    eq('clean text unchanged ' + clean, CP.fixMojibake(clean).text, clean);
  ok('mojibake report names chain', CP.fixMojibakeOp('ZaÅ¼Ã³Å‚Ä‡').includes('decoded as windows-1252'));
}

// ---------------------------------------------------------------------------
// timestamps: values cross-checked with Python datetime and published examples
// ---------------------------------------------------------------------------
{
  const T = [
    ['unix_s', '1700000000', '2023-11-14T22:13:20Z'], ['unix_ms', '1700000000123', '2023-11-14T22:13:20.123Z'], ['unix_us', '999975904473780', '2001-09-08T19:05:04.47378Z'],
    ['unix_ns', '396555068842950000', '1982-07-26T18:11:08.84295Z'], ['filetime', '126444495044737800', '2001-09-08T19:05:04.47378Z'], ['webkit', '12644449504473780', '2001-09-08T19:05:04.47378Z'],
    ['cocoa', '721692800', '2023-11-14T22:13:20Z'], ['cocoa_ns', '21668704473780000', '2001-09-08T19:05:04.47378Z'], ['hfs', '3782844800', '2023-11-14T22:13:20Z'],
    ['ntp64', '0xe8fe6f8080000000', '2023-11-14T22:13:20.5Z'], ['ntp64_era1', '0xa00000000', '2036-02-07T06:28:26Z'], ['ntp32', '3908988800', '2023-11-14T22:13:20Z'],
    ['dos', '0x576eb1aa', '2023-11-14T22:13:20Z'], ['exfat', '576eb1aa9684', '2023-11-14T21:13:21.5Z'], ['dotnet_ticks', '631355727044737800', '2001-09-08T19:05:04.47378Z'],
    ['dotnet_binary', '5243041745472125704', '2001-09-08T19:05:04.47378Z'], ['oadate', '-1.25', '1899-12-29T06:00:00Z'], ['excel1900', '59', '1900-02-28T00:00:00Z'],
    ['excel1900', '61', '1900-03-01T00:00:00Z'], ['excel1900', '45000', '2023-03-15T00:00:00Z'], ['excel1904', '43538', '2023-03-15T00:00:00Z'],
    ['gps', '1384035218', '2023-11-14T22:13:20Z'], ['julian', '2460263.425925926', '2023-11-14T22:13:20Z'], ['mjd', '60262.92592592593', '2023-11-14T22:13:20Z'],
    ['totp30', '56666666', '2023-11-14T22:13:00Z'],
    ['ulid', '01ARZ3NDEKTSV4RRFFQ69G5FAV', '2016-07-30T23:54:10.259Z'],
    ['uuid', 'c232ab00-9414-11ec-b3c8-9f6bdeced846', '2022-02-22T19:22:22Z'], // RFC 9562 test vectors
    ['uuid', '1ec9414c-232a-6b00-b3c8-9f6bdeced846', '2022-02-22T19:22:22Z'], ['uuid', '017f22e2-79b0-7cc3-98c4-dc0c0c07398f', '2022-02-22T19:22:22Z'],
    ['objectid', '507f1f77bcf86cd799439011', '2012-10-17T21:13:27Z'], ['ksuid', '0ujtsYcgvSTl8PAuAdqWYSMnLOv', '2017-10-10T04:00:47Z'],
    ['snowflake_discord', '175928847299117063', '2016-04-30T11:18:25.796Z'], ['firebase', '-NJ2nB8sL2kxVXa0aB1x', '2022-12-12T00:47:08.92Z'],
    ['systemtime', 'e7070b0002000e0016000d0014007b00', '2023-11-14T22:13:20.123Z'],
  ];
  for (const [fmt, v, iso] of T) eq(`timestamp ${fmt} ${v}`, first(TS.timestampConvertOp(v, fmt, 'iso')), iso);
  for (const [fmt, v, iso] of T.slice(0, 25)) {
    if (['oadate', 'julian', 'mjd', 'exfat', 'dotnet_binary', 'excel1900', 'excel1904', 'ntp64_era1', 'totp30'].includes(fmt)) continue;
    const back = first(TS.timestampConvertOp(iso, 'iso', fmt));
    const norm = (x) => (/^0x/i.test(x) ? BigInt(x).toString() : x);
    eq(`timestamp reverse ${fmt}`, norm(back), norm(v));
  }
  ok('uuid v1 node reported', TS.timestampConvertOp('c232ab00-9414-11ec-b3c8-9f6bdeced846', 'uuid', 'all').includes('9f:6b:de:ce:d8:46'));
  const id1 = TS.identifyTimestamp('1700000000');
  eq('identify unix seconds first', id1.candidates[0].format, 'unix_s');
  const id2 = TS.identifyTimestamp('133444736000000000');
  eq('identify filetime first', id2.candidates[0].format, 'filetime');
  const id3 = TS.identifyTimestamp('01ARZ3NDEKTSV4RRFFQ69G5FAV');
  eq('identify ulid', id3.candidates[0].format, 'ulid');
  const id4 = TS.identifyTimestamp('c5a2 6557'.replace(' ', ''));
  ok('identify little-endian hex', id4.candidates.some((c) => c.format === 'unix_s' && c.source.includes('little-endian') && c.iso === '2016-06-18T19:36:37Z'), JSON.stringify(id4.candidates.slice(0, 3)));
  const id5 = TS.identifyTimestamp('e7070b0002000e0016000d0014007b00');
  eq('identify systemtime', id5.candidates[0].format, 'systemtime');
  ok('identify states UTC', TS.timestampIdentifyOp('1700000000').includes('UTC'));
  eq('convert to ulid smallest', first(TS.timestampConvertOp('2016-07-30T23:54:10.259Z', 'iso', 'ulid')), '01ARZ3NDEK0000000000000000');
  ok('bad timestamp input error', TS.timestampConvertOp('abc', 'unix_s', 'iso').startsWith('Error:'));
}

// ---------------------------------------------------------------------------
// number theory: values from Python pow / sympy
// ---------------------------------------------------------------------------
{
  // composites that fool weak tests, Mersenne primes, and a large BPSW-range prime
  const composites = ['561', '1105', '3215031751', '2152302898747', '3474749660383', '341550071728321', '3825123056546413051', '318665857834031151167461', '3317044064679887385961981',
    String((2n ** 127n - 1n) * (2n ** 89n - 1n)), String(1194649n * 1194649n)];
  for (const c of composites) ok('composite ' + c.slice(0, 30), !NT.isPrime(B(c)).prime);
  for (const p of [2n ** 61n - 1n, 2n ** 89n - 1n, 2n ** 127n - 1n, 2n ** 521n - 1n, 2n ** 255n - 19n]) ok('prime ' + p.toString().slice(0, 20), NT.isPrime(p).prime);
  eq('next prime', NT.nextPrime(B('1000000000000')), B('1000000000039'));
  eq('prev prime', NT.prevPrime(B('1000000000000')), B('999999999989'));
  eq('modpow', NT.modPowOp('4 13 497'), '445 (0x1bd)');
  eq('modinv', NT.modInverse(17n, 3120n), 2753n);
  ok('modinv none', NT.modInverseOp('6 9').startsWith('Error:'));
  const e = NT.egcd(240n, 46n); ok('egcd', e.g === 2n && 240n * e.x + 46n * e.y === 2n);
  eq('crt', NT.crtOp('2 3\n3 5\n2 7').split('\n')[0], 'x = 23 (mod 105)');
  ok('crt inconsistent', NT.crtOp('1 4\n2 6').startsWith('Error:'));
  eq('crt non-coprime', NT.crt([[2n, 4n], [4n, 6n]]).x, 10n);
  const r = NT.iroot(B('1000000000000000000000000000001'), 3n); ok('iroot floor', r.root === 10000000000n && !r.exact);
  eq('iroot exact', NT.iroot(2n ** 300n, 5n).root, 2n ** 60n);
  ok('iroot exact flag', NT.iroot(3n ** 99n, 3n).exact && !NT.iroot(3n ** 99n + 1n, 3n).exact);
  // sympy discrete_log fixtures
  for (const [g, h, p, x] of [['42178441141', '24331722464', '66516391607', '1028743389'], ['1182645', '490413', '5915509', '5069027'], ['1628095297', '1048141350', '2036260921', '299179762']])
    eq(`dlog ${p}`, NT.discreteLog(B(g), B(h), B(p), B(p)).x, B(x));
  ok('dlog limit stated', NT.discreteLogOp('3 5 1000003', 4).includes('limited to 2^4'));
  eq('jacobi', NT.jacobi(1001n, 9907n), -1);
  eq('legendre residue', NT.jacobi(2n, 7n), 1);
  // sympy sqrt_mod fixture (256-bit prime)
  eq('sqrt mod 256-bit', NT.sqrtMod(B('35083051120674698635775530141416163176673019514303040682616292387313031498030'), B('69295755479757876936936563507214928105839941048203961032290296827577122118281')).map(String).join(','),
    '33750218605072612217927955345919927841783436076984716114653038456925249207868,35545536874685264719008608161295000264056504971219244917637258370651872910413');
  eq('sqrt mod non-residue', NT.sqrtMod(B('32025775700860586589322357323827761468036716417648566664065720519934878855575'), B('81404002459940667223537127572593341086800042385639472653139632366396540656853')).length, 0);
  eq('sqrt mod p=1 mod 8', NT.sqrtMod(10n, 13n).map(String).join(','), '6,7');
  eq('continued fraction', NT.continuedFraction(17993n, 90581n).terms.join(','), '0,5,29,4,1,3,2,4,3');
  ok('continued fraction convergent', NT.continuedFractionOp('17993/90581').includes('29 / 146'));
  eq('int to bytes LE', NT.intToBytesOp(String(2n ** 64n + 5n), 'little', 9), '050000000000000001');
  eq('int to bytes signed', NT.intToBytesOp('-129', 'big', 2, 'hex', true), 'ff7f');
  eq('int to bytes text', NT.intToBytesOp('0x666c6167', 'big', 0, 'text'), 'flag');
  eq('bytes to int signed LE', NT.bytesToIntOp('ff7f', 'little', 'hex', true), '32767 (0x7fff)');
  eq('bytes to int text', NT.bytesToIntOp('flag', 'big', 'text'), '1718378855 (0x666c6167)');
  const cs = NT.columnStats('a,1.5\nb,2.25\nc,-3\nd,10\ne,7.125\nf,0.1\ng,0.2', 'auto', 2);
  eq('stats sum exact', cs.sum, '18.175');
  eq('stats product off by default', cs.product, undefined);
  eq('stats product exact', NT.columnStats('a,1.5\nb,2.25\nc,-3\nd,10\ne,7.125\nf,0.1\ng,0.2', 'auto', 2, false, 'auto', 'auto', 'exact').product, '-14.428125');
  eq('stats median', cs.median, '1.5');
  ok('stats stdev', Math.abs(+cs.stdevPop - 4.139324232533713) < 1e-12 && Math.abs(+cs.stdevSample - 4.47098116961452) < 1e-12);
  ok('stats huge exact', NT.columnStats('99999999999999999999\n1', 'auto', 1).sum === '100000000000000000000');
  ok('stats skipped listed', NT.columnStatsOp('1\nx\n2').includes('line 2: x'));
  ok('not integer error', NT.modPowOp('2 x 5').startsWith('Error:'));
  // input leniency: congruence forms and separators
  for (const form of ['2 mod 3, 3 mod 5, 2 mod 7', 'x = 2 mod 3; x = 3 mod 5\nx = 2 mod 7', 'x ≡ 2 (mod 3), x ≡ 3 (mod 5), x ≡ 2 (mod 7)', 'x≡2(mod 3) x≡3(mod 5) x≡2(mod 7)',
    '(2, 3), (3, 5), (2, 7)', '(2 3)(3 5)(2 7)', '2 3\n3 5\n2 7', '2, 3\n3, 5\n2, 7', '2 3 3 5 2 7', '2 mod 0x3, 3 mod 5, 0x2 mod 7', '2 mod 3\n3 mod 5;2 mod 7'])
    eq('crt form ' + JSON.stringify(form), NT.crtOp(form).split('\n')[0], 'x = 23 (mod 105)');
  eq('crt digit separators', NT.crtOp('x = 1\u202f000 mod 1_009, 5 mod 7').split('\n')[0], 'x = 7054 (mod 7063)');
  ok('crt junk rejected', NT.crtOp('2 mod 3, junk').startsWith('Error:'));
  ok('crt odd count rejected', NT.crtOp('2 3 5').startsWith('Error:'));
  for (const form of ['4 13 497', '4, 13, 497', '4\n13\n497', '4^13 mod 497', '4; 13; 0x1f1', 'b=4 e=13 m=497', '(4, 13, 497)'])
    eq('modpow form ' + JSON.stringify(form), NT.modPowOp(form), '445 (0x1bd)');
  for (const form of ['17 3120', '17, 3120', '17 mod 3120', '1_7\n3_120', '17, 3\u00a0120', "17 3'120", '0x11 0xc30'])
    eq('modinv form ' + JSON.stringify(form), NT.modInverseOp(form), '2753 (0xac1)');
  eq('egcd comma', NT.egcdOp('240,46').split('\n')[0], 'gcd = 2');
  eq('jacobi parens', NT.jacobiOp('(1001, 9907)').split('\n')[0], '(1001 / 9907) = -1');
  eq('sqrt mod form', NT.sqrtModOp('10 mod 13'), '6\n7');
  eq('dlog named', NT.discreteLogOp('g=3 h=13 p=17').split('\n')[0], 'x = 4');
  eq('gcd semicolons hex', NT.gcdLcmOp('12; 18; 0x1e'), 'gcd = 6\nlcm = 180');
  eq('iroot underscores', NT.irootOp('1_000_000', 3), '1000000: floor root = 100  (exact)');
  eq('is prime separators', NT.isPrimeOp('2_147_483_647').split(':')[1].trim().split(' ')[0], 'PRIME');
}

// ---------------------------------------------------------------------------
// QA regressions
// ---------------------------------------------------------------------------
{
  // U1: stateful decoders never carry state between calls
  eq('U1 iso-2022-jp first call', CP.decodeTextOp('1b2442264e1b2842', 'iso-2022-jp', 'hex'), 'ξ');
  eq('U1 iso-2022-jp second call', CP.decodeTextOp('1b2442264e1b2842', 'iso-2022-jp', 'hex'), 'ξ');
  CP.decodeTextOp('1b2442264e', 'iso-2022-jp', 'hex');
  eq('U1 after truncated input', CP.decodeTextOp('4142', 'iso-2022-jp', 'hex'), 'AB');
  // U2-U4: QA mojibake set, zero false repairs of clean text, no success claimed on a wrong or partial repair
  let exact = 0, falseRepair = 0, falseSuccess = 0, broken = 0, clean = 0;
  for (const [kind, input, orig] of FIX.mojibake) {
    const r = CP.fixMojibake(input);
    if (r.text === orig) exact++;
    if (kind === 'clean' || kind === 'ambig') { clean++; if (r.changed) falseRepair++; } else broken++;
    if (r.text !== orig && r.status === 'repaired') falseSuccess++;
  }
  ok(`U2-U4 QA mojibake set (${broken} broken + ${clean} clean)`, exact >= FIX.mojibake.length - 1, `${exact}/${FIX.mojibake.length}`);
  eq('U2 no false repairs of clean text', falseRepair, 0);
  eq('U4 no success claimed on wrong repairs', falseSuccess, 0);
  eq('U2 French NBSP untouched', CP.fixMojibake('RÉSUMÉ : CAFÉ !').text, 'RÉSUMÉ : CAFÉ !');
  eq('U3 Spanish via iso-8859-2', CP.fixMojibake(CP.decodeBytes(new TextEncoder().encode('El niño comió piñata en el año pasado.'), 'iso-8859-2')).text, 'El niño comió piñata en el año pasado.');
  const sug = CP.fixMojibake('Il a dit "Ã©"');
  ok('U3 isolated token only suggested', sug.status === 'suggested' && !sug.changed && sug.alternatives[0].text === 'Il a dit "é"');
  const two = CP.fixMojibake('Hasƒπ¬Ço wygasƒπ¬Ço');
  ok('U4 two-layer macintosh chain', two.text === 'Hasło wygasło' && two.steps.length === 2 && two.status === 'repaired');
  const rep = CP.fixMojibakeOp('ZaÅ¼Ã³Å‚Ä‡');
  ok('U4 report has status, confidence and candidate chains', /Status: +repaired/.test(rep) && /Confidence: +high/.test(rep) && /Candidate chains/.test(rep));
  const part = CP.fixMojibake('Emoji test ├░┼Ş╦ťÔéČ and ├é┬ę 2024 ├óÔéČ╦ťok├óÔéČÔäó');
  ok('U4 two-layer windows-1252 > cp852 emoji repaired', part.text === 'Emoji test \u{1F600} and \u00a9 2024 \u2018ok\u2019' && part.status === 'repaired');
  const half = CP.fixMojibake('Smart â€œquotesâ€ and Ã©tÃ© Ã');
  ok('U4 residual damage never reported as success', half.status !== 'repaired' || CP.mojibakeMarkers(half.text).length === 0);
  ok('U4 residual positions in report', /Status: +partially repaired; residual damage at 13/.test(CP.fixMojibakeOp('Smart \u00e2\u20ac\u0153quotes\u00e2\u20ac and \u00c3\u00a9t\u00c3\u00a9 \u00c3')));
  // U10: brute force on the QA sample set; ties flagged
  let top1 = 0, top3 = 0;
  for (const [, h, text] of FIX.bruteforce) {
    const r = CP.bruteForceEncodings(Uint8Array.from(Buffer.from(h, 'hex')));
    const i = r.findIndex((x) => x.text === text);
    if (i === 0) top1++; if (i >= 0 && i < 3) top3++;
  }
  ok(`U10 brute force top-1 ${top1}/${FIX.bruteforce.length}`, top1 >= 112);
  eq('U10 brute force top-3', top3, FIX.bruteforce.length);
  ok('U10 Hebrew ranked in top 2', CP.bruteForceEncodings(CP.encodeText('דג סקרן שט בים מאוכזב ולפתע מצא חברה', 'windows-1255').bytes).slice(0, 2).some((g) => g.encodings.includes('windows-1255')));
  ok('U10 ties are flagged', /tie: equally plausible/.test(CP.encodingBruteForceOp(CP.encodeTextOp('Grüße', 'windows-1252'), 0)));
  // U15: runtime limitations are stated instead of silent damage
  const lim = CP.runtimeLimitation('euc-kr');
  if (lim) ok('U15 euc-kr limitation stated', CP.decodeTextOp('8c63', 'euc-kr', 'hex').includes('UHC'));
  else ok('U15 euc-kr UHC decodes', CP.decodeTextOp('8c63', 'euc-kr', 'hex') === '똠');
  // U16: code page 1047 variants
  eq('U16 ibm1047 canonical 0x15 = NEL', CP.decodeBytes(Uint8Array.from([0x15, 0x25]), 'ibm1047'), '\u0085\n');
  eq('U16 ibm1047-unix 0x15 = LF', CP.decodeBytes(Uint8Array.from([0x15, 0x25]), 'ibm1047-unix'), '\n\u0085');
}
{
  // U5: non-ISO strings read as UTC (or the given zone), ambiguous orders rejected, assumptions printed
  eq('U5 month-name date as UTC', first(TS.timestampConvertOp('Jan 2 2024 10:00', 'iso', 'unix_s')), '1704189600');
  eq('U5 source zone IANA', first(TS.timestampConvertOp('Jan 2 2024 10:00', 'iso', 'unix_s', 'Europe/Warsaw')), '1704186000');
  eq('U5 source zone offset', first(TS.timestampConvertOp('2024-01-02 10:00', 'iso', 'unix_s', '+05:30')), '1704169800');
  ok('U5 assumption printed', /Assumed: no zone in the input; read as UTC/.test(TS.timestampConvertOp('2024-01-02 10:00', 'iso', 'unix_s')));
  ok('U5 ambiguous day/month rejected with both readings', /ambiguous.*2024-01-02.*2024-02-01/.test(TS.timestampConvertOp('02/01/2024', 'iso', 'iso')));
  eq('U5 dmy order parameter', first(TS.timestampConvertOp('02/01/2024', 'iso', 'iso', 'UTC', 'dmy')), '2024-01-02T00:00:00Z');
  eq('U5 mdy order parameter', first(TS.timestampConvertOp('02/01/2024', 'iso', 'iso', 'UTC', 'mdy')), '2024-02-01T00:00:00Z');
  eq('U5 explicit zone wins', first(TS.timestampConvertOp('Tue, 02 Jan 2024 10:00:00 +0100', 'iso', 'unix_s', 'Asia/Tokyo')), '1704186000');
  eq('U5 wall-clock format uses source zone', first(TS.timestampConvertOp('0x576eb1aa', 'dos', 'iso', 'Europe/Warsaw')), '2023-11-14T21:13:20Z');
  // U6: negative values with fractions
  eq('U6 cocoa negative fraction', first(TS.timestampConvertOp('2000-06-01T00:00:00.25Z', 'iso', 'cocoa')), '-18489599.75');
  eq('U6 unix_s -1 ns', first(TS.timestampConvertOp('-0.000000001', 'unix_s', 'unix_s')), '-0.000000001');
  eq('U6 gps negative fraction round trip', first(TS.timestampConvertOp(first(TS.timestampConvertOp('1979-12-31T23:59:59.25Z', 'iso', 'gps')), 'gps', 'iso')), '1979-12-31T23:59:59.25Z');
  eq('U6 unix_ms negative', first(TS.timestampConvertOp('1969-12-31T23:59:59.9995Z', 'iso', 'unix_ms')), '-0.5');
  // U11: HFS+ / NTP32 with sub-seconds
  eq('U11 hfs sub-second', first(TS.timestampConvertOp('2024-02-29T12:00:01.5Z', 'iso', 'hfs')), '3792052801');
  eq('U11 ntp32 sub-second', first(TS.timestampConvertOp('2024-02-29T12:00:01.5Z', 'iso', 'ntp32')), '3918196801');
  // U12: OLE dates before 1899-12-30
  eq('U12 OLE -1.25 to date', first(TS.timestampConvertOp('-1.25', 'oadate', 'iso')), '1899-12-29T06:00:00Z');
  eq('U12 date to OLE -1.25', first(TS.timestampConvertOp('1899-12-29T06:00:00Z', 'iso', 'oadate')), '-1.25');
  eq('U12 date to OLE -2.5', first(TS.timestampConvertOp('1899-12-28T12:00:00Z', 'iso', 'oadate')), '-2.5');
  // U13: date validity, leap seconds
  ok('U13 Feb 30 rejected', TS.timestampConvertOp('2024-02-30', 'iso', 'iso').startsWith('Error:'));
  eq('U13 real leap second accepted', first(TS.timestampConvertOp('2016-12-31T23:59:60Z', 'iso', 'unix_s')), '1483228800');
  ok('U13 leap second note', /leap second/.test(TS.timestampConvertOp('2016-12-31T23:59:60Z', 'iso', 'unix_s')));
  ok('U13 fake leap second rejected', TS.timestampConvertOp('2024-06-30T23:59:60Z', 'iso', 'iso').startsWith('Error:'));
  ok('U13 GPS leap second noted', /leap second 2016-12-31T23:59:60Z/.test(TS.timestampConvertOp('1167264017', 'gps', 'iso')));
  eq('U13 year 0001', first(TS.timestampConvertOp('0001-01-01T00:00:00Z', 'iso', 'dotnet_ticks')), '0');
  // U14: .NET range
  ok('U14 .NET ticks above MaxValue rejected', TS.timestampConvertOp('3155378976000000000', 'dotnet_ticks', 'iso').startsWith('Error:'));
  eq('U14 .NET MaxValue', first(TS.timestampConvertOp('3155378975999999999', 'dotnet_ticks', 'iso')), '9999-12-31T23:59:59.9999999Z');
  // U19: exact Julian output, whole FILETIME ticks
  eq('U19 Julian exact', first(TS.timestampConvertOp('2026-12-09T13:45:30.123Z', 'iso', 'julian')), '2461384.0732653125');
  eq('U19 FILETIME whole ticks', first(TS.timestampConvertOp('2023-11-14T22:13:20.00000005Z', 'iso', 'filetime')), '133444736000000000');
  // identify: ties flagged
  ok('identify ambiguous ties flagged', /AMBIGUOUS/.test(TS.timestampIdentifyOp('1088664729')));
}
{
  // U7: column 0 means every field
  const c0 = NT.columnStats('1 2 3\n4 5 6', 'auto', 0);
  ok('U7 column 0 = every field', c0.count === 6 && c0.sum === '21');
  // U8: decimal comma, quoted CSV, thousands separators, resolution printed
  eq('U8 decimal comma auto', NT.columnStats('1,5\n2,5\n3,5').sum, '7.5');
  eq('U8 quoted CSV grouping', NT.columnStats('"1,000",x\n"2,000",y').sum, '3000');
  eq('U8 thousands space', NT.columnStats('1 000\n2 000', 'auto', 1, false, 'auto', 'space').sum, '3000');
  eq('U8 NBSP is a digit separator', NT.columnStats('1 000\n5').sum, '1005');
  eq('U8 decimal comma with semicolons', NT.columnStats('a;1,5\nb;2,25', 'auto', 2).sum, '3.75');
  ok('U8 resolution printed', /decimal separator: comma/.test(NT.columnStatsOp('1,5\n2,5')) && /field delimiter/.test(NT.columnStatsOp('1,5\n2,5')));
  // U9: product optional, scientific
  ok('U9 product off by default', !/product/.test(NT.columnStatsOp('1\n2\n3')));
  let rows = ''; for (let i = 1; i <= 100000; i++) rows += i + '\n';
  const t0 = Date.now();
  const big = NT.columnStats(rows, 'auto', 1, false, 'auto', 'auto', 'scientific');
  ok('U9 100k product scientific and fast', big.product === '2.824229408e+456573' && Date.now() - t0 < 5000, `${big.product} ${Date.now() - t0} ms`);
  // U17: extra arguments rejected
  ok('U17 extra modpow argument', NT.modPowOp('2 10 1000 5').startsWith('Error:'));
  ok('U17 extra modinv argument', NT.modInverseOp('3 7 9').startsWith('Error:'));
  // U18: consistent byte-length errors
  ok('U18 negative too wide', NT.intToBytesOp('-129', 'big', 1, 'hex', true).startsWith('Error:'));
  ok('U18 positive too wide', NT.intToBytesOp('256', 'big', 1, 'hex').startsWith('Error:'));
  // U19: cosmetics
  eq('U19 negative hex', NT.modInverseOp('-129 1000').length > 0 && NT.bytesToIntOp('ff7f', 'big', 'hex', true), '-129 (-0x81)');
  ok('U19 0 and 1', /0: neither prime nor composite/.test(NT.isPrimeOp('0 1')) && /1: neither prime nor composite/.test(NT.isPrimeOp('0 1')));
  ok('U19 negatives', /not applicable/.test(NT.isPrimeOp('-7')));
  eq('U19 mean without float noise', NT.columnStats('0.1\n0.2\n0.4').mean, '0.233333333333333');
}

console.log(`tests/utilPack.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
