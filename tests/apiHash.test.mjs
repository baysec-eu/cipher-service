// API hash resolution test. Run: node tests/apiHash.test.mjs
// Oracles: published constants (ROR-13 function hashes, block_api combined
// module+function hashes, reflective-loader module hashes, CRC check values,
// FNV / Adler / Jenkins / Murmur3 test vectors) plus vectors produced by an
// independent Python reference implementation (zlib for CRC-32 and Adler-32,
// separately written code for everything else). Fixtures: two MinGW x64 PE
// files (one with hash tables and immediate compares, one clean control),
// embedded gzip+base64, and raw shellcode-like blobs generated here. Uses the
// real WinAPI export pack through src/lib/winapi/winapiData.js.
import { gunzipSync } from 'zlib';
import { readFileSync } from 'fs';
const H = await import('../src/lib/binary/apiHash.js');

let pass = 0, fail = 0;
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`PASS  ${name}`); }
  else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
}
function eq(name, got, want) {
  const g = JSON.stringify(got), w = JSON.stringify(want);
  ok(name, g === w, g === w ? '' : `\n   want=${w}\n   got =${g}`);
}
const hx = (v) => '0x' + (v >>> 0).toString(16).toUpperCase().padStart(8, '0');
const enc = (s) => new TextEncoder().encode(s);

// ---------------------------------------------------------------------------
// 1) published constants
// ---------------------------------------------------------------------------
{
  const ror = { LoadLibraryA: 0xEC0E4E8E, GetProcAddress: 0x7C0DFCAA, ExitProcess: 0x73E2D87E, WinExec: 0x0E8AFE98, VirtualAlloc: 0x91AFCA54, NtFlushInstructionCache: 0x534C0AB8 };
  for (const [n, v] of Object.entries(ror)) eq('ror13 ' + n, hx(H.hashName('ror13', n)), hx(v));
  const blk = [['kernel32.dll', 'LoadLibraryA', 0x0726774C], ['kernel32.dll', 'WinExec', 0x876F8B31], ['ws2_32.dll', 'WSAStartup', 0x006B8029], ['kernel32.dll', 'ExitProcess', 0x56A2B5F0]];
  for (const [m, n, v] of blk) eq('block_api ' + m + '!' + n, hx(H.hashName('ror13_module', n, m)), hx(v));
  // reflective loader module hashes (ROR-13 over UTF-16 uppercase name, no terminator)
  eq('module kernel32.dll ror13/utf16_upper', hx(H.hashModule('ror13', 'utf16_upper', 'kernel32.dll')), '0x6A4ABC5B');
  eq('module ntdll.dll ror13/utf16_upper', hx(H.hashModule('ror13', 'utf16_upper', 'ntdll.dll')), '0x3CFA685D');
  eq('crc32 check', hx(H.hashBytes('crc32', enc('123456789'))), '0xCBF43926');
  eq('crc32c check', hx(H.hashBytes('crc32c', enc('123456789'))), '0xE3069283');
  eq('fnv1a "a"', hx(H.hashBytes('fnv1a', enc('a'))), '0xE40C292C');
  eq('fnv1 "a"', hx(H.hashBytes('fnv1', enc('a'))), '0x050C5D7E');
  eq('fnv1a "foobar"', hx(H.hashBytes('fnv1a', enc('foobar'))), '0xBF9CF968');
  eq('fnv1 "foobar"', hx(H.hashBytes('fnv1', enc('foobar'))), '0x31F0B262');
  eq('adler32 "Wikipedia"', hx(H.hashBytes('adler32', enc('Wikipedia'))), '0x11E60398');
  eq('jenkins "a"', hx(H.hashBytes('jenkins', enc('a'))), '0xCA2E9442');
  eq('jenkins fox', hx(H.hashBytes('jenkins', enc('The quick brown fox jumps over the lazy dog'))), '0x519E91F5');
  eq('murmur3 ""', hx(H.hashBytes('murmur3', enc(''))), '0x00000000');
  eq('murmur3 "hello"', hx(H.hashBytes('murmur3', enc('hello'))), '0x248BFA47');
  eq('murmur3 fox', hx(H.hashBytes('murmur3', enc('The quick brown fox jumps over the lazy dog'))), '0x2E4FF723');
}

// ---------------------------------------------------------------------------
// 2) independent Python reference vectors
// ---------------------------------------------------------------------------
const PYREF = {"fn":{"LoadLibraryA":{"ror13":3960360590,"ror13_null":1953980530,"rol5_add":857398748,"rol7_xor":3366748198,"rol3_xor":2752707977,"crc32":1069661581,"crc32_lower":3857196267,"crc32_upper":1893363195,"crc32_raw":3225305714,"crc32c":650275366,"crc32c_lower":959197511,"crc32c_upper":2208219513,"crc32c_raw":3644691929,"djb2":1606414587,"djb2_lower":107362651,"djb2_upper":3070701531,"djb2_xor":32348893,"sdbm":3744185324,"fnv1":2468541147,"fnv1a":1404176143,"fnv1a_lower":1304195375,"adler32":494994583,"jenkins":3962820501,"murmur2":597284863,"murmur3":2156868655},"GetProcAddress":{"ror13":2081291434,"ror13_null":3847479407,"rol5_add":2580108688,"rol7_xor":532736750,"rol3_xor":4065368964,"crc32":3380355071,"crc32_lower":1295634796,"crc32_upper":2786175825,"crc32_raw":914612224,"crc32c":1135264893,"crc32c_lower":1635897272,"crc32c_upper":2035087274,"crc32c_raw":3159702402,"djb2":3476142879,"djb2_lower":2182557567,"djb2_upper":3738157503,"djb2_xor":2866785035,"sdbm":2162779528,"fnv1":3730779849,"fnv1a":4176762661,"fnv1a_lower":3102009669,"adler32":667354491,"jenkins":2408581220,"murmur2":1078358430,"murmur3":639404269},"ExitProcess":{"ror13":1944246398,"ror13_null":3287523094,"rol5_add":3964047239,"rol7_xor":2509253401,"rol3_xor":3875482809,"crc32":621844428,"crc32_lower":1815159175,"crc32_upper":3778196335,"crc32_raw":3673122867,"crc32c":3893891885,"crc32c_lower":1851976258,"crc32c_upper":3867388506,"crc32c_raw":401075410,"djb2":3077125022,"djb2_lower":38237150,"djb2_upper":3511948926,"djb2_xor":2428900046,"sdbm":2993350289,"fnv1":3271494628,"fnv1a":243334458,"fnv1a_lower":1386532666,"adler32":438174842,"jenkins":1242194187,"murmur2":69827203,"murmur3":1071185189},"WinExec":{"ror13":243990168,"ror13_null":4106253399,"rol5_add":2567204121,"rol7_xor":3904859565,"rol3_xor":24049483,"crc32":1224646942,"crc32_lower":661731260,"crc32_upper":406112678,"crc32_raw":3070320353,"crc32c":4047105229,"crc32c_lower":457669627,"crc32c_upper":3508001247,"crc32c_raw":247862066,"djb2":698766968,"djb2_lower":3372186296,"djb2_upper":3703416280,"djb2_xor":2354605742,"sdbm":3593364557,"fnv1":2262815710,"fnv1a":1100429264,"fnv1a_lower":2434443344,"adler32":179110580,"jenkins":1097452029,"murmur2":2404753511,"murmur3":1123043872},"VirtualAlloc":{"ror13":2444216916,"ror13_null":1386515838,"rol5_add":1224373764,"rol7_xor":1769630462,"rol3_xor":2870399150,"crc32":164498762,"crc32_lower":3493788086,"crc32_upper":1158459558,"crc32_raw":4130468533,"crc32c":1235601755,"crc32c_lower":1616825386,"crc32c_upper":3672914964,"crc32c_raw":3059365540,"djb2":942411671,"djb2_lower":1490734039,"djb2_upper":159105623,"djb2_xor":435928905,"sdbm":970040906,"fnv1":3242444217,"fnv1a":52974849,"fnv1a_lower":117496385,"adler32":527434963,"jenkins":3811108800,"murmur2":3780671753,"murmur3":3246292669},"NtAllocateVirtualMemory":{"ror13":3543911101,"ror13_null":1441700318,"rol5_add":4114207987,"rol7_xor":156412388,"rol3_xor":2292634626,"crc32":3765841899,"crc32_lower":3246999656,"crc32_upper":3883163872,"crc32_raw":529125396,"crc32c":4130032898,"crc32c_lower":1478896886,"crc32c_upper":2326517849,"crc32c_raw":164934397,"djb2":1737737036,"djb2_lower":3329044428,"djb2_upper":4152604908,"djb2_xor":4027870434,"sdbm":3325655689,"fnv1":1188179254,"fnv1a":3395795320,"fnv1a_lower":16377272,"adler32":1821575496,"jenkins":3812230847,"murmur2":1219618583,"murmur3":3470254879},"RtlMoveMemory":{"ror13":3474253915,"ror13_null":1121876135,"rol5_add":1010982280,"rol7_xor":3078157361,"rol3_xor":141826040,"crc32":470602588,"crc32_lower":3884162639,"crc32_upper":3251608746,"crc32_raw":3824364707,"crc32c":122184672,"crc32c_lower":2585105698,"crc32c_upper":646537114,"crc32c_raw":4172782623,"djb2":67270151,"djb2_lower":3151683175,"djb2_upper":2157618375,"djb2_xor":121408479,"sdbm":3271869372,"fnv1":2697859195,"fnv1a":623561727,"fnv1a_lower":3249079967,"adler32":600573251,"jenkins":4260847784,"murmur2":2190052368,"murmur3":1717126254},"WSAStartup":{"ror13":1006431691,"ror13_null":1851383783,"rol5_add":2924876845,"rol7_xor":3453908349,"rol3_xor":3796953818,"crc32":2700475539,"crc32_lower":1536304682,"crc32_upper":1343044373,"crc32_raw":1594491756,"crc32c":75136064,"crc32c_lower":3232851731,"crc32c_upper":4084293081,"crc32c_raw":4219831231,"djb2":1630062211,"djb2_lower":2576039683,"djb2_upper":338594243,"djb2_xor":1763238053,"sdbm":1200044984,"fnv1":2874968555,"fnv1a":538074207,"fnv1a_lower":478211103,"adler32":331547615,"jenkins":2615827289,"murmur2":3709384788,"murmur3":3538470204},"connect":{"ror13":1621817836,"ror13_null":3479373143,"rol5_add":2769854701,"rol7_xor":3990421130,"rol3_xor":29206060,"crc32":1959786783,"crc32_lower":1959786783,"crc32_upper":1267336965,"crc32_raw":2335180512,"crc32c":30719610,"crc32c_lower":30719610,"crc32c_upper":3414432862,"crc32c_raw":4264247685,"djb2":3547745743,"djb2_lower":3547745743,"djb2_upper":3878975727,"djb2_xor":3716431323,"sdbm":3480625514,"fnv1":3663186417,"fnv1a":2866859257,"fnv1a_lower":2866859257,"adler32":194839275,"jenkins":14162415,"murmur2":1544846100,"murmur3":1223115691},"InternetOpenUrlW":{"ror13":2114973023,"ror13_null":1794895999,"rol5_add":1540608218,"rol7_xor":3095248240,"rol3_xor":3558633755,"crc32":4122063025,"crc32_lower":2158241388,"crc32_upper":4101380530,"crc32_raw":172904270,"crc32c":3705515851,"crc32c_lower":168362489,"crc32c_upper":4152730873,"crc32c_raw":589451444,"djb2":2405213130,"djb2_lower":2655881290,"djb2_upper":192128586,"djb2_xor":1808053430,"sdbm":3622609171,"fnv1":516836156,"fnv1a":3805245286,"fnv1a_lower":1073193318,"adler32":914884198,"jenkins":2044850786,"murmur2":2977132631,"murmur3":14422112},"CreateRemoteThread":{"ror13":1925029085,"ror13_null":3874199020,"rol5_add":1915876460,"rol7_xor":3860362419,"rol3_xor":1247766210,"crc32":4286614544,"crc32_lower":3176917742,"crc32_upper":3127664634,"crc32_raw":8352751,"crc32c":578116819,"crc32c_lower":2099169769,"crc32c_upper":3046307843,"crc32c_raw":3716850476,"djb2":2855303005,"djb2_lower":3590683581,"djb2_upper":623580541,"djb2_xor":347503531,"sdbm":3573989932,"fnv1":3996406683,"fnv1a":3281568867,"fnv1a_lower":3550435651,"adler32":1118439193,"jenkins":2794307353,"murmur2":595135483,"murmur3":710511178},"memcpy":{"ror13":1569089904,"ror13_null":1266871347,"rol5_add":3767016057,"rol7_xor":1572403991,"rol3_xor":3150137,"crc32":3510742995,"crc32_lower":3510742995,"crc32_upper":565798997,"crc32_raw":784224300,"crc32c":1130899521,"crc32c_lower":1130899521,"crc32c_upper":3026389464,"crc32c_raw":3164067774,"djb2":226653584,"djb2_lower":226653584,"djb2_upper":3230152912,"djb2_xor":1468197706,"sdbm":1035853687,"fnv1":3611958542,"fnv1a":2757553252,"fnv1a_lower":2757553252,"adler32":146997900,"jenkins":3068945763,"murmur2":2581698250,"murmur3":3809553094},"_wcsicmp":{"ror13":1464554818,"ror13_null":2853354074,"rol5_add":2372279590,"rol7_xor":1032268271,"rol3_xor":168458712,"crc32":2081463915,"crc32_lower":2081463915,"crc32_upper":1129668721,"crc32_raw":2213503380,"crc32c":2457814476,"crc32c_lower":2457814476,"crc32c_upper":1479534568,"crc32c_raw":1837152819,"djb2":3753805530,"djb2_lower":3753805530,"djb2_upper":4085035514,"djb2_xor":3309167850,"sdbm":1851184421,"fnv1":1065606158,"fnv1a":3299445660,"fnv1a_lower":3299445660,"adler32":250151766,"jenkins":3334572399,"murmur2":2244535905,"murmur3":373433112},"A":{"ror13":65,"ror13_null":34078720,"rol5_add":65,"rol7_xor":65,"rol3_xor":65,"crc32":3554254475,"crc32_lower":3904355907,"crc32_upper":3554254475,"crc32_raw":740712820,"crc32c":3782069742,"crc32c_lower":3251651376,"crc32c_upper":3782069742,"crc32c_raw":512897553,"djb2":177638,"djb2_lower":177670,"djb2_upper":177638,"djb2_xor":177636,"sdbm":65,"fnv1":84696414,"fnv1a":3289118412,"fnv1a_lower":3826002220,"adler32":4325442,"jenkins":2181104624,"murmur2":636687721,"murmur3":1423767502},"ZwQuerySystemInformation":{"ror13":3865168610,"ror13_null":1461138190,"rol5_add":1113795350,"rol7_xor":3158614321,"rol3_xor":1594735486,"crc32":4151704519,"crc32_lower":688073299,"crc32_upper":4045995169,"crc32_raw":143262776,"crc32c":2975739093,"crc32c_lower":2061727072,"crc32c_upper":2798976968,"crc32c_raw":1319228202,"djb2":4192330359,"djb2_lower":862780151,"djb2_upper":2270472183,"djb2_xor":3875868427,"sdbm":2926175954,"fnv1":4236271399,"fnv1a":3684919167,"fnv1a_lower":3324047615,"adler32":2070809075,"jenkins":1788688751,"murmur2":4234468407,"murmur3":3478581511},"CryptAcquireContextW":{"ror13":1136823280,"ror13_null":1602362900,"rol5_add":1195034428,"rol7_xor":2329402914,"rol3_xor":635118996,"crc32":1553374196,"crc32_lower":213366783,"crc32_upper":939009268,"crc32_raw":2741593099,"crc32c":2495702646,"crc32c_lower":2221310171,"crc32c_upper":3637953424,"crc32c_raw":1799264649,"djb2":2682713181,"djb2_lower":368383197,"djb2_upper":3303545437,"djb2_xor":3333965401,"sdbm":1775571088,"fnv1":15793293,"fnv1a":1904708541,"fnv1a_lower":2780433853,"adler32":1411516441,"jenkins":869824802,"murmur2":1264599081,"murmur3":2302313794},"SetWindowsHookExA":{"ror13":2660982479,"ror13_null":4135384282,"rol5_add":2921022368,"rol7_xor":3025685978,"rol3_xor":3139863,"crc32":2315972327,"crc32_lower":2773744497,"crc32_upper":4280481365,"crc32_raw":1978994968,"crc32c":630766839,"crc32c_lower":2695307089,"crc32c_upper":2162629930,"crc32c_raw":3664200456,"djb2":1815021451,"djb2_lower":3468336171,"djb2_upper":3768875531,"djb2_xor":180656999,"sdbm":3596918122,"fnv1":1653639593,"fnv1a":4167977329,"fnv1a_lower":2653061201,"adler32":1019283111,"jenkins":3076037693,"murmur2":1207316161,"murmur3":169107053},"Pie":{"ror13":55055461,"ror13_null":2737314368,"rol5_add":85381,"rol7_xor":1324261,"rol3_xor":5933,"crc32":437957275,"crc32_lower":576189563,"crc32_upper":3035674353,"crc32_raw":3857010020,"crc32c":2378082206,"crc32c_lower":1828347018,"crc32c_upper":3532180034,"crc32c_raw":1916885089,"djb2":193467683,"djb2_lower":193502531,"djb2_upper":193466595,"djb2_xor":193467417,"sdbm":667808396,"fnv1":1109895865,"fnv1a":3477574229,"fnv1a_lower":1782644405,"adler32":36307231,"jenkins":834833576,"murmur2":622743625,"murmur3":3394459795},"abc":{"ror13":51386531,"ror13_null":3306690688,"rol5_add":102563,"rol7_xor":1601891,"rol3_xor":6963,"crc32":891568578,"crc32_lower":891568578,"crc32_upper":2743272264,"crc32_raw":3403398717,"crc32c":910901175,"crc32c_lower":910901175,"crc32c_upper":2285480319,"crc32c_raw":3384066120,"djb2":193485963,"djb2_lower":193485963,"djb2_upper":193450027,"djb2_xor":193409669,"sdbm":807794786,"fnv1":1134309195,"fnv1a":440920331,"fnv1a_lower":440920331,"adler32":38600999,"jenkins":3977453403,"murmur2":324500635,"murmur3":3017643002},"RegisterServiceCtrlHandlerExW":{"ror13":1973112332,"ror13_null":1885580506,"rol5_add":1194276668,"rol7_xor":3049961978,"rol3_xor":3452207298,"crc32":4294545659,"crc32_lower":1070314568,"crc32_upper":2225960342,"crc32_raw":421636,"crc32c":853419400,"crc32c_lower":2078685550,"crc32c_upper":2943246679,"crc32c_raw":3441547895,"djb2":328877250,"djb2_lower":3792758146,"djb2_upper":1215793634,"djb2_xor":1537015978,"sdbm":3574099031,"fnv1":1346828902,"fnv1a":1623645048,"fnv1a_lower":1814535992,"adler32":2915765118,"jenkins":3165569496,"murmur2":2951323996,"murmur3":3115040681},"LdrGetProcedureAddressForCaller":{"ror13":152467615,"ror13_null":3304605875,"rol5_add":717576733,"rol7_xor":3260738774,"rol3_xor":285698661,"crc32":3446099408,"crc32_lower":3726131237,"crc32_upper":2200626590,"crc32_raw":848867887,"crc32c":2320712724,"crc32c_lower":888524391,"crc32c_upper":2127019107,"crc32c_raw":1974254571,"djb2":1541500240,"djb2_lower":735945232,"djb2_upper":3330202160,"djb2_xor":615832028,"sdbm":1401088535,"fnv1":4092221754,"fnv1a":2667353128,"fnv1a_lower":1901631784,"adler32":3232762924,"jenkins":2063305894,"murmur2":1995346764,"murmur3":1867518762}},"block":[["kernel32.dll","LoadLibraryA",119961420],["kernel32.dll","GetProcAddress",2013460297],["kernel32.dll","ExitProcess",1453503984],["kernel32.dll","WinExec",2272234289],["kernel32.dll","VirtualAlloc",3847464024],["kernel32.dll","NtAllocateVirtualMemory",3902648504],["kernel32.dll","RtlMoveMemory",3582824321],["kernel32.dll","WSAStartup",17364673],["ntdll.dll","LoadLibraryA",3004266433],["ntdll.dll","GetProcAddress",602798014],["ntdll.dll","ExitProcess",42841701],["ntdll.dll","WinExec",861572006],["ntdll.dll","VirtualAlloc",2436801741],["ntdll.dll","NtAllocateVirtualMemory",2491986221],["ntdll.dll","RtlMoveMemory",2172162038],["ntdll.dll","WSAStartup",2901669686],["ws2_32.dll","LoadLibraryA",109641908],["ws2_32.dll","GetProcAddress",2003140785],["ws2_32.dll","ExitProcess",1443184472],["ws2_32.dll","WinExec",2261914777],["ws2_32.dll","VirtualAlloc",3837144512],["ws2_32.dll","NtAllocateVirtualMemory",3892328992],["ws2_32.dll","RtlMoveMemory",3572504809],["ws2_32.dll","WSAStartup",7045161]],"mod":{"kernel32.dll":{"ror13/ascii_lower":2414663231,"ror13/ascii_upper":1848363543,"ror13/utf16_lower":3210411375,"ror13/utf16_upper":1783282779,"ror13/utf16_upper_null":2460948186,"rol5_add/ascii_lower":2690338607,"rol5_add/ascii_upper":2413210119,"rol5_add/utf16_lower":4074258945,"rol5_add/utf16_upper":2915499441,"rol5_add/utf16_upper_null":469157559,"rol7_xor/ascii_lower":1260387982,"rol7_xor/ascii_upper":1800627902,"rol7_xor/utf16_lower":1509069228,"rol7_xor/utf16_upper":1290978541,"rol7_xor/utf16_upper_null":2973455164,"rol3_xor/ascii_lower":3003836096,"rol3_xor/ascii_upper":2542464937,"rol3_xor/utf16_lower":4069408853,"rol3_xor/utf16_upper":3013219653,"rol3_xor/utf16_upper_null":3867496812,"crc32/ascii_lower":1793498882,"crc32/ascii_upper":2576044830,"crc32/utf16_lower":785007500,"crc32/utf16_upper":4151855617,"crc32/utf16_upper_null":3469442120,"crc32_raw/ascii_lower":2501468413,"crc32_raw/ascii_upper":1718922465,"crc32_raw/utf16_lower":3509959795,"crc32_raw/utf16_upper":143111678,"crc32_raw/utf16_upper_null":825525175,"crc32c/ascii_lower":1085297845,"crc32c/ascii_upper":3011187674,"crc32c/utf16_lower":1971227496,"crc32c/utf16_upper":1639104435,"crc32c/utf16_upper_null":2450331758,"crc32c_raw/ascii_lower":3209669450,"crc32c_raw/ascii_upper":1283779621,"crc32c_raw/utf16_lower":2323739799,"crc32c_raw/utf16_upper":2655862860,"crc32c_raw/utf16_upper_null":1844635537,"djb2/ascii_lower":1883303541,"djb2/ascii_upper":1843107157,"djb2/utf16_lower":62636437,"djb2/utf16_upper":1341582453,"djb2/utf16_upper_null":694410677,"djb2_xor/ascii_lower":1040201845,"djb2_xor/ascii_upper":1462695637,"djb2_xor/utf16_lower":3703596437,"djb2_xor/utf16_upper":4203835765,"djb2_xor/utf16_upper_null":3836977845,"sdbm/ascii_lower":2407458418,"sdbm/ascii_upper":1399641682,"sdbm/utf16_lower":1841579568,"sdbm/utf16_upper":2813108048,"sdbm/utf16_upper_null":78772048,"fnv1/ascii_lower":3611405519,"fnv1/ascii_upper":3495226927,"fnv1/utf16_lower":1123825853,"fnv1/utf16_upper":1494318941,"fnv1/utf16_upper_null":2878967589,"fnv1a/ascii_lower":2749822659,"fnv1a/ascii_upper":701355107,"fnv1a/utf16_lower":3339026445,"fnv1a/utf16_upper":3798735085,"fnv1a/utf16_upper_null":3255905077,"adler32/ascii_lower":489227345,"adler32/ascii_upper":357106481,"adler32/utf16_lower":978453585,"adler32/utf16_upper":714212145,"adler32/utf16_upper_null":821297969,"jenkins/ascii_lower":3559198553,"jenkins/ascii_upper":3425263715,"jenkins/utf16_lower":2707025151,"jenkins/utf16_upper":2259010242,"jenkins/utf16_upper_null":3271175359,"murmur2/ascii_lower":3764524287,"murmur2/ascii_upper":3841424436,"murmur2/utf16_lower":128638652,"murmur2/utf16_upper":1146722651,"murmur2/utf16_upper_null":2476237081,"murmur3/ascii_lower":814237301,"murmur3/ascii_upper":2768699782,"murmur3/utf16_lower":3262770035,"murmur3/utf16_upper":3494011386,"murmur3/utf16_upper_null":1164621989},"ntdll.dll":{"ror13/ascii_lower":3472287778,"ror13/ascii_upper":2910116850,"ror13/utf16_lower":2386258289,"ror13/utf16_upper":1023043677,"ror13/utf16_upper_null":1050285903,"rol5_add/ascii_lower":3738767269,"rol5_add/ascii_upper":2631428733,"rol5_add/utf16_lower":201797561,"rol5_add/utf16_upper":3086101368,"rol5_add/utf16_upper_null":3366839007,"rol7_xor/ascii_lower":2872091914,"rol7_xor/ascii_upper":2339910696,"rol7_xor/utf16_lower":449928469,"rol7_xor/utf16_upper":248843268,"rol7_xor/utf16_upper_null":1124139957,"rol3_xor/ascii_lower":1629521420,"rol3_xor/ascii_upper":1169329964,"rol3_xor/utf16_lower":1720478139,"rol3_xor/utf16_upper":1738029306,"rol3_xor/utf16_upper_null":3859693209,"crc32/ascii_lower":2227199552,"crc32/ascii_upper":1613819793,"crc32/utf16_lower":645496439,"crc32/utf16_upper":3289551712,"crc32/utf16_upper_null":1294106548,"crc32_raw/ascii_lower":2067767743,"crc32_raw/ascii_upper":2681147502,"crc32_raw/utf16_lower":3649470856,"crc32_raw/utf16_upper":1005415583,"crc32_raw/utf16_upper_null":3000860747,"crc32c/ascii_lower":704549375,"crc32c/ascii_upper":3550242167,"crc32c/utf16_lower":2305334423,"crc32c/utf16_upper":3895953209,"crc32c/utf16_upper_null":1772456250,"crc32c_raw/ascii_lower":3590417920,"crc32c_raw/ascii_upper":744725128,"crc32c_raw/utf16_lower":1989632872,"crc32c_raw/utf16_upper":399014086,"crc32c_raw/utf16_upper_null":2522511045,"djb2/ascii_lower":584300013,"djb2/ascii_upper":517648621,"djb2/utf16_lower":298430541,"djb2/utf16_upper":1977943885,"djb2/utf16_upper_null":2202275469,"djb2_xor/ascii_lower":3910839633,"djb2_xor/ascii_upper":1328412945,"djb2_xor/utf16_lower":4150169265,"djb2_xor/utf16_upper":948573873,"djb2_xor/utf16_upper_null":2204796657,"sdbm/ascii_lower":3526238228,"sdbm/ascii_upper":4100478932,"sdbm/utf16_lower":2366045560,"sdbm/utf16_upper":3465719416,"sdbm/utf16_upper_null":2402480760,"fnv1/ascii_lower":2846666195,"fnv1/ascii_upper":712933075,"fnv1/utf16_lower":3194253649,"fnv1/utf16_upper":1141826577,"fnv1/utf16_upper_null":1357751545,"fnv1a/ascii_lower":2787785531,"fnv1a/ascii_upper":341012667,"fnv1a/utf16_lower":484333305,"fnv1a/utf16_upper":3102206457,"fnv1a/utf16_upper_null":647078177,"adler32/ascii_lower":302973833,"adler32/ascii_upper":216990345,"adler32/utf16_lower":605946761,"adler32/utf16_upper":433980041,"adler32/utf16_upper_null":519045769,"jenkins/ascii_lower":2075662058,"jenkins/ascii_upper":3547223233,"jenkins/utf16_lower":1152106538,"jenkins/utf16_upper":3162255177,"jenkins/utf16_upper_null":2681795244,"murmur2/ascii_lower":1084077318,"murmur2/ascii_upper":3587471210,"murmur2/utf16_lower":966841385,"murmur2/utf16_upper":2783235698,"murmur2/utf16_upper_null":1208121632,"murmur3/ascii_lower":2440449418,"murmur3/ascii_upper":3957421367,"murmur3/utf16_lower":2270317495,"murmur3/utf16_upper":1780390901,"murmur3/utf16_upper_null":2409857022},"ws2_32.dll":{"ror13/ascii_lower":1407383494,"ror13/ascii_upper":853667750,"ror13/utf16_lower":1263044497,"ror13/utf16_upper":172508801,"ror13/utf16_upper_null":2450628674,"rol5_add/ascii_lower":692581012,"rol5_add/ascii_upper":692276852,"rol5_add/utf16_lower":1881006058,"rol5_add/utf16_upper":739105754,"rol5_add/utf16_upper_null":930048176,"rol7_xor/ascii_lower":3602664396,"rol7_xor/ascii_upper":4139015164,"rol7_xor/utf16_lower":3428466651,"rol7_xor/utf16_upper":3629787867,"rol7_xor/utf16_upper_null":2327246358,"rol3_xor/ascii_lower":3425101327,"rol3_xor/ascii_upper":3961974574,"rol3_xor/utf16_lower":2020390023,"rol3_xor/utf16_upper":964490631,"rol3_xor/utf16_upper_null":1597858254,"crc32/ascii_lower":4147439637,"crc32/ascii_upper":2889821164,"crc32/utf16_lower":3440039726,"crc32/utf16_upper":3098194367,"crc32/utf16_upper_null":2665651000,"crc32_raw/ascii_lower":147527658,"crc32_raw/ascii_upper":1405146131,"crc32_raw/utf16_lower":854927569,"crc32_raw/utf16_upper":1196772928,"crc32_raw/utf16_upper_null":1629316295,"crc32c/ascii_lower":2020665016,"crc32c/ascii_upper":848465159,"crc32c/utf16_lower":1502069654,"crc32c/utf16_upper":1745277061,"crc32c/utf16_upper_null":2220490029,"crc32c_raw/ascii_lower":2274302279,"crc32c_raw/ascii_upper":3446502136,"crc32c_raw/utf16_lower":2792897641,"crc32c_raw/utf16_upper":2549690234,"crc32c_raw/utf16_upper_null":2074477266,"djb2/ascii_lower":2597391119,"djb2/ascii_upper":2314222191,"djb2/utf16_lower":3339419407,"djb2/utf16_upper":883608175,"djb2/utf16_upper_null":176628271,"djb2_xor/ascii_lower":2659549671,"djb2_xor/ascii_upper":2420705671,"djb2_xor/utf16_lower":354220071,"djb2_xor/utf16_upper":567413831,"djb2_xor/utf16_upper_null":3733338631,"sdbm/ascii_lower":3559749726,"sdbm/ascii_upper":909867070,"sdbm/utf16_lower":4223320374,"sdbm/utf16_upper":1519999446,"sdbm/utf16_upper_null":3671969494,"fnv1/ascii_lower":1828553379,"fnv1/ascii_upper":1978771011,"fnv1/utf16_lower":1413808559,"fnv1/utf16_upper":3842336591,"fnv1/utf16_upper_null":185664871,"fnv1a/ascii_lower":4147172099,"fnv1a/ascii_upper":1590480227,"fnv1a/utf16_lower":867909543,"fnv1a/utf16_upper":375515079,"fnv1a/utf16_upper_null":808117919,"adler32/ascii_lower":305660747,"adler32/ascii_upper":253231787,"adler32/utf16_lower":611320651,"adler32/utf16_upper":506462891,"adler32/utf16_upper_null":595985067,"jenkins/ascii_lower":3338380075,"jenkins/ascii_upper":801608218,"jenkins/utf16_lower":2377258116,"jenkins/utf16_upper":1939044490,"jenkins/utf16_upper_null":1886737361,"murmur2/ascii_lower":3825354345,"murmur2/ascii_upper":705886676,"murmur2/utf16_lower":1467606198,"murmur2/utf16_upper":1439530605,"murmur2/utf16_upper_null":1154933454,"murmur3/ascii_lower":2500732877,"murmur3/ascii_upper":3820095443,"murmur3/utf16_lower":3034991493,"murmur3/utf16_upper":3273952923,"murmur3/utf16_upper_null":3526481287},"KERNELBASE.dll":{"ror13/ascii_lower":55682130,"ror13/ascii_upper":3515782681,"ror13/utf16_lower":2202074168,"ror13/utf16_upper":770685667,"ror13/utf16_upper_null":2079242443,"rol5_add/ascii_lower":3073224177,"rol5_add/ascii_upper":1688799367,"rol5_add/utf16_lower":852939122,"rol5_add/utf16_upper":3720445213,"rol5_add/utf16_upper_null":99907447,"rol7_xor/ascii_lower":3879922243,"rol7_xor/ascii_upper":3306058608,"rol7_xor/utf16_lower":3499105624,"rol7_xor/utf16_upper":3313780749,"rol7_xor/utf16_upper_null":302215521,"rol3_xor/ascii_lower":3388712224,"rol3_xor/ascii_upper":3983130185,"rol3_xor/utf16_lower":3830156658,"rol3_xor/utf16_upper":2770262051,"rol3_xor/utf16_upper_null":1203112169,"crc32/ascii_lower":2816241267,"crc32/ascii_upper":3972447088,"crc32/utf16_lower":1456110479,"crc32/utf16_upper":1635694907,"crc32/utf16_upper_null":3486947217,"crc32_raw/ascii_lower":1478726028,"crc32_raw/ascii_upper":322520207,"crc32_raw/utf16_lower":2838856816,"crc32_raw/utf16_upper":2659272388,"crc32_raw/utf16_upper_null":808020078,"crc32c/ascii_lower":2417329441,"crc32c/ascii_upper":1610459576,"crc32c/utf16_lower":1297799456,"crc32c/utf16_upper":3641211285,"crc32c/utf16_upper_null":1634063304,"crc32c_raw/ascii_lower":1877637854,"crc32c_raw/ascii_upper":2684507719,"crc32c_raw/utf16_lower":2997167839,"crc32c_raw/utf16_upper":653756010,"crc32c_raw/utf16_upper_null":2660903991,"djb2/ascii_lower":2803995947,"djb2/ascii_upper":65778571,"djb2/utf16_lower":571227275,"djb2/utf16_upper":2528331499,"djb2/utf16_upper_null":278965675,"djb2_xor/ascii_lower":176691169,"djb2_xor/ascii_upper":3183543617,"djb2_xor/utf16_lower":2498990465,"djb2_xor/utf16_upper":3204951393,"djb2_xor/utf16_upper_null":2678622625,"sdbm/ascii_lower":1650974436,"sdbm/ascii_upper":37076676,"sdbm/utf16_lower":976040826,"sdbm/utf16_upper":534727962,"sdbm/utf16_upper_null":399925274,"fnv1/ascii_lower":1437233275,"fnv1/ascii_upper":2222830235,"fnv1/utf16_lower":1310059025,"fnv1/utf16_upper":906402289,"fnv1/utf16_upper_null":1207172569,"fnv1a/ascii_lower":3178076439,"fnv1a/ascii_upper":2439137399,"fnv1a/utf16_lower":3987958825,"fnv1a/utf16_upper":3879336137,"fnv1a/utf16_upper_null":1055446129,"adler32/ascii_lower":711132551,"adler32/ascii_upper":499319783,"adler32/utf16_lower":1422263687,"adler32/utf16_upper":998638567,"adler32/utf16_upper_null":1129579495,"jenkins/ascii_lower":1796376106,"jenkins/ascii_upper":191612922,"jenkins/utf16_lower":1280249526,"jenkins/utf16_upper":814253075,"jenkins/utf16_upper_null":1337367373,"murmur2/ascii_lower":1958067118,"murmur2/ascii_upper":2485268025,"murmur2/utf16_lower":3751582772,"murmur2/utf16_upper":1710500614,"murmur2/utf16_upper_null":161183279,"murmur3/ascii_lower":67981335,"murmur3/ascii_upper":3336796146,"murmur3/utf16_lower":1478656463,"murmur3/utf16_upper":2456936416,"murmur3/utf16_upper_null":1352476945},"amsi.dll":{"ror13/ascii_lower":3776624069,"ror13/ascii_upper":3751324053,"ror13/utf16_lower":852053503,"ror13/utf16_upper":3783806442,"ror13/utf16_upper_null":1645443768,"rol5_add/ascii_lower":749248784,"rol5_add/ascii_upper":3936885735,"rol5_add/utf16_lower":29767627,"rol5_add/utf16_upper":2981180298,"rol5_add/utf16_upper_null":3301845702,"rol7_xor/ascii_lower":2501542386,"rol7_xor/ascii_upper":2505183440,"rol7_xor/utf16_lower":3855783703,"rol7_xor/utf16_upper":3788948998,"rol7_xor/utf16_upper_null":2978068597,"rol3_xor/ascii_lower":229332492,"rol3_xor/ascii_upper":154754860,"rol3_xor/utf16_lower":1308544261,"rol3_xor/utf16_upper":1307221060,"rol3_xor/utf16_upper_null":2057769235,"crc32/ascii_lower":149522963,"crc32/ascii_upper":1860745569,"crc32/utf16_lower":4189226423,"crc32/utf16_upper":1184878736,"crc32/utf16_upper_null":3058371758,"crc32_raw/ascii_lower":4145444332,"crc32_raw/ascii_upper":2434221726,"crc32_raw/utf16_lower":105740872,"crc32_raw/utf16_upper":3110088559,"crc32_raw/utf16_upper_null":1236595537,"crc32c/ascii_lower":2594545109,"crc32c/ascii_upper":2328907491,"crc32c/utf16_lower":1381319255,"crc32c/utf16_upper":3687213672,"crc32c/utf16_upper_null":3872256496,"crc32c_raw/ascii_lower":1700422186,"crc32c_raw/ascii_upper":1966059804,"crc32c_raw/utf16_lower":2913648040,"crc32c_raw/utf16_upper":607753623,"crc32c_raw/utf16_upper_null":422710799,"djb2/ascii_lower":3673755609,"djb2/ascii_upper":1720593145,"djb2/utf16_lower":2604876313,"djb2/utf16_upper":3257064761,"djb2/utf16_upper_null":3595505529,"djb2_xor/ascii_lower":3472143641,"djb2_xor/ascii_upper":1871065465,"djb2_xor/utf16_lower":2737752409,"djb2_xor/utf16_upper":340938041,"djb2_xor/utf16_upper_null":1914339193,"sdbm/ascii_lower":1505900728,"sdbm/ascii_upper":3744739480,"sdbm/utf16_lower":2745666796,"sdbm/utf16_upper":977520076,"sdbm/utf16_upper_null":2938478540,"fnv1/ascii_lower":2643223385,"fnv1/ascii_upper":2372049081,"fnv1/utf16_lower":1423214369,"fnv1/utf16_upper":3906761665,"fnv1/utf16_upper_null":521630761,"fnv1a/ascii_lower":25671297,"fnv1a/ascii_upper":2939551265,"fnv1a/utf16_lower":2606723881,"fnv1a/utf16_upper":3921677257,"fnv1a/utf16_upper_null":1391763313,"adler32/ascii_lower":233964309,"adler32/ascii_upper":166855221,"adler32/utf16_lower":467927829,"adler32/utf16_upper":333709877,"adler32/utf16_upper_null":407765557,"jenkins/ascii_lower":3892194929,"jenkins/ascii_upper":3886002228,"jenkins/utf16_lower":3314622163,"jenkins/utf16_upper":44727271,"jenkins/utf16_upper_null":2623952200,"murmur2/ascii_lower":1161487487,"murmur2/ascii_upper":3466856197,"murmur2/utf16_lower":1638379078,"murmur2/utf16_upper":3992330908,"murmur2/utf16_upper_null":2363921154,"murmur3/ascii_lower":2643374686,"murmur3/ascii_upper":512986906,"murmur3/utf16_lower":2293817710,"murmur3/utf16_upper":3318988462,"murmur3/utf16_upper_null":3169546596}}};
{
  let bad = 0, n = 0;
  for (const [name, algs] of Object.entries(PYREF.fn)) for (const [a, v] of Object.entries(algs)) { n++; if (H.hashName(a, name) !== v) { bad++; console.log('   mismatch', a, name); } }
  for (const [m, name, v] of PYREF.block) { n++; if (H.hashName('ror13_module', name, m) !== v) { bad++; console.log('   mismatch block', m, name); } }
  for (const [m, tabs] of Object.entries(PYREF.mod)) for (const [k, v] of Object.entries(tabs)) { const [p, e] = k.split('/'); n++; if (H.hashModule(p, e, m) !== v) { bad++; console.log('   mismatch module', k, m); } }
  ok('python reference vectors (' + n + ' values, every algorithm and module encoding)', bad === 0, bad + ' mismatches');
  const algIds = new Set(H.ALGORITHMS.map(a => a.id).filter(a => a !== 'ror13_module'));
  eq('python vectors cover every function algorithm', [...algIds].every(a => a in PYREF.fn.LoadLibraryA), true);
}

// ---------------------------------------------------------------------------
// 3) table build through the real loader
// ---------------------------------------------------------------------------
const t0 = Date.now();
const T = await H.getHashTables();
console.log(`      table build ${T.buildMs.toFixed(0)} ms (incl. pack load ${Date.now() - t0} ms), ${T.count} entries, ${T.names.length} names, ${T.pairs.length} pairs, ${T.modules.length} modules`);
ok('tables built from export pack', T.names.length > 20000 && T.pairs.length >= T.names.length);
ok('table build under 5 s', T.buildMs < 5000, T.buildMs + ' ms');
eq('cached tables reused', (await H.getHashTables()) === T, true);

// deterministic PRNG
function prng(seed) { let x = seed >>> 0 || 1; return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x; }; }
function randomBytes(n, seed) { const r = prng(seed); const b = new Uint8Array(n); for (let i = 0; i < n; i++) b[i] = r() & 0xff; return b; }
function u32le(v) { return [v & 0xff, (v >>> 8) & 0xff, (v >>> 16) & 0xff, (v >>> 24) & 0xff]; }

// ---------------------------------------------------------------------------
// 4) raw shellcode-like blobs: one per algorithm, push imm32 + call ebp
// ---------------------------------------------------------------------------
const SET = [['kernel32.dll', 'LoadLibraryA'], ['kernel32.dll', 'GetProcAddress'], ['kernel32.dll', 'VirtualAlloc'], ['kernel32.dll', 'CreateThread'], ['kernel32.dll', 'WaitForSingleObject'], ['wininet.dll', 'InternetOpenA']];
for (const A of H.ALGORITHMS) {
  const body = [];
  const filler = randomBytes(2048, 0x1234 + A.id.length * 7);
  let fp = 0;
  for (const [m, n] of SET) {
    for (let i = 0; i < 9; i++) body.push(filler[fp++]);
    body.push(0x68, ...u32le(H.hashName(A.id, n, m)), 0xFF, 0xD5);
  }
  for (let i = 0; i < 64; i++) body.push(filler[fp++]);
  const blob = Uint8Array.from(body);
  const r = await H.resolveApiHashes(blob);
  const got = r.algorithms.find(x => x.id === A.id);
  ok('blob ' + A.id + ' significant', !!got, got ? '' : JSON.stringify(r.notSignificant.find(x => x.id === A.id)));
  if (got) {
    eq('blob ' + A.id + ' resolves exactly the set', got.functions, SET.map(s => s[1]).sort());
    if (A.block) eq('blob ' + A.id + ' module-qualified names', got.hits.map(h => h.names.join('|')), SET.map(([m, n]) => m + '!' + n));
    ok('blob ' + A.id + ' all hits clustered', got.hits.every(h => h.clustered));
  }
  const others = r.algorithms.filter(x => x.id !== A.id && !x.aliasOf);
  eq('blob ' + A.id + ' no other algorithm significant', others.map(x => x.id), []);
  if (!got || !r.finding) console.log(H.formatApiHashReport(r));
}

// ---------------------------------------------------------------------------
// 5) MinGW PE fixtures
// ---------------------------------------------------------------------------
const FX_HASH = gunzipSync(Buffer.from(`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`.replace(/\s+/g, ''), 'base64'));
const FX_CLEAN = gunzipSync(Buffer.from(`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`.replace(/\s+/g, ''), 'base64'));
{
  const r = await H.resolveApiHashes(new Uint8Array(FX_HASH));
  eq('PE: significant algorithms', r.algorithms.map(a => a.id).sort(), ['crc32', 'djb2', 'fnv1a', 'ror13_module']);
  const fns = Object.fromEntries(r.algorithms.map(a => [a.id, a.functions]));
  eq('PE: block_api set', fns.ror13_module, ['CreateThread', 'GetProcAddress', 'LoadLibraryA', 'VirtualAlloc', 'VirtualProtect', 'WaitForSingleObject']);
  eq('PE: crc32 set', fns.crc32, ['CloseHandle', 'CreateFileW', 'DeleteFileW', 'ReadFile', 'WriteFile']);
  eq('PE: djb2 set', fns.djb2, ['RegCloseKey', 'RegOpenKeyExW', 'RegQueryValueExW', 'RegSetValueExW']);
  eq('PE: fnv1a set', fns.fnv1a, ['HttpOpenRequestW', 'HttpSendRequestW', 'InternetConnectW', 'InternetOpenW', 'InternetReadFile']);
  // offsets / RVAs cross-checked with a disassembler listing of the fixture:
  // cmp $0xae1ecf1f,%eax at VA 0x14000147e (imm at rva 0x147f), .rdata raw 0x2200 -> rva 0x4000
  const fh = r.algorithms.find(a => a.id === 'fnv1a').hits.find(h => h.value === '0xAE1ECF1F');
  eq('PE: fnv1a immediate location', [fh.offset, fh.rva, fh.section], [0x87f, 0x147f, '.text']);
  const bh = r.algorithms.find(a => a.id === 'ror13_module').hits[0];
  eq('PE: block table location', [bh.offset, bh.rva, bh.section, bh.value, bh.names], [0x2240, 0x4040, '.rdata', '0x0726774C', ['kernel32.dll!LoadLibraryA']]);
  eq('PE: finding', r.finding, { text: 'API hashing - resolves functions by hash instead of name', attack: 'T1027.007' });
  ok('PE: core functions noted', r.algorithms.find(a => a.id === 'ror13_module').coreFunctions.includes('GetProcAddress'));
  const c = await H.resolveApiHashes(new Uint8Array(FX_CLEAN));
  eq('clean PE: no significant algorithm', c.algorithms.length, 0);
  eq('clean PE: no finding', c.finding, null);
  ok('clean PE: verdict text', /No significant API hashing/.test(c.result));
}

// ---------------------------------------------------------------------------
// 6) false positives and speed on random data
// ---------------------------------------------------------------------------
{
  const big = randomBytes(10 * 1024 * 1024, 0xC0FFEE);
  const t = Date.now();
  const r = await H.resolveApiHashes(big);
  const ms = Date.now() - t;
  console.log(`      10 MB random scan ${ms} ms, raw table hits ${r.stats.rawTableHits}, max score ${Math.max(...r.notSignificant.map(a => a.score)).toFixed(2)}`);
  eq('10 MB random: nothing significant', r.algorithms.length, 0);
  ok('10 MB random: scan under 10 s', ms < 10000, ms + ' ms');
  ok('10 MB random: random hits occurred and were judged by chance', r.notSignificant.some(a => a.distinctValues > 0));
  // one isolated pair of real hashes in a small blob is not enough
  const pair = Uint8Array.from([...randomBytes(100, 7), ...u32le(0xEC0E4E8E), ...randomBytes(40, 8), ...u32le(0x7C0DFCAA), ...randomBytes(100, 9)]);
  const rp = await H.resolveApiHashes(pair);
  eq('two hashes only: below MIN_DISTINCT', rp.algorithms.length, 0);
}

// ---------------------------------------------------------------------------
// 7) robustness and reports
// ---------------------------------------------------------------------------
{
  const mal = new Uint8Array(300); mal[0] = 0x4d; mal[1] = 0x5a; mal[0x3c] = 0x40; mal.set([0x50, 0x45, 0, 0], 0x40); mal[0x46] = 0xff; mal[0x47] = 0xff;
  let threw = false, r;
  try { r = await H.resolveApiHashes(mal); } catch { threw = true; }
  ok('malformed PE: no exception', !threw && r && Array.isArray(r.algorithms));
  const tiny = await H.resolveApiHashes(new Uint8Array([1, 2]));
  ok('tiny input: warning', tiny.warnings.length === 1 && tiny.algorithms.length === 0);
  const rep = await H.apiHashResolveReport('data:application/octet-stream;base64,' + FX_HASH.toString('base64'));
  ok('report: title', rep.startsWith('API Hash Resolution\n==================='));
  ok('report: finding line', rep.includes('Finding: API hashing - resolves functions by hash instead of name (ATT&CK T1027.007)'));
  ok('report: block hit line', rep.includes('0x0726774C  offset 0x2240 rva 0x4040 [.rdata]  kernel32.dll!LoadLibraryA'));
  ok('report: not significant section', rep.includes('Not significant'));
  ok('report: empty input error', (await H.apiHashResolveReport('')).startsWith('Error: '));
  const comp = H.apiHashComputeReport('LoadLibraryA kernel32.dll!WinExec ntdll.dll');
  ok('compute: ror13 LoadLibraryA', /ror13\s+0xEC0E4E8E/.test(comp));
  ok('compute: block_api WinExec', /ror13_module\s+0x876F8B31/.test(comp));
  ok('compute: block_api needs module', comp.includes('(needs module!function)'));
  ok('compute: module encodings', comp.includes('module ror13/utf16_upper') && /module ror13\/utf16_upper\s+0x3CFA685D/.test(comp));
  ok('compute: empty error', H.apiHashComputeReport('  ').startsWith('Error: '));
  const rows = H.computeApiHashes(['GetProcAddress']);
  eq('computeApiHashes structured', rows[0].functionHashes.ror13, '0x7C0DFCAA');
  eq('OPS ids', H.OPS.map(o => o.id), ['api_hash_resolve', 'api_hash_compute']);
  ok('OPS shape', H.OPS.every(o => o.name && o.category === 'binary_analysis' && typeof o.func === 'function' && Array.isArray(o.params)));
  const src = readFileSync(new URL('../src/lib/binary/apiHash.js', import.meta.url), 'utf8');
  ok('no em or en dashes in module', !/[–—]/.test(src));
}

console.log(`apiHash.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
