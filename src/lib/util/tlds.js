// Top-level domain allowlist for text extraction: every IANA ccTLD, the
// legacy / sponsored gTLDs, the commonly seen new gTLDs and the reserved
// names analysts meet in samples (test, example, invalid, localhost, local,
// onion). Pure data, worker-safe.

const CC = ('ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bv bw by bz ' +
  'ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ' +
  'ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ' +
  'ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mf mg mh mk ml mm mn mo mp mq mr ms mt ' +
  'mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru ' +
  'rw sa sb sc sd se sg sh si sj sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ' +
  'ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw');

const GENERIC = ('com net org info biz gov edu mil int arpa aero asia cat coop jobs mobi museum name pro tel travel xxx post ' +
  'test example invalid localhost local onion ' +
  'app dev page xyz top site online club shop store tech cloud space website live life world today news blog email link ' +
  'click download host services support network digital solutions agency company center group global media one zone fun ' +
  'icu buzz cyou cfd sbs rest monster bond lol win bid loan work date racing review stream science party trade webcam men ' +
  'accountant faith cricket gdn kim ooo vip wang ltd best uno ink red blue pink black art design studio photo pics ' +
  'pictures plus run inc business finance financial bank money cash capital fund pay express ventures systems software ' +
  'codes computer domains hosting server mail chat social game games bet casino poker porn sex adult dating love gift ' +
  'gifts tips guru expert academy school university college education institute tools tube video audio music movie ' +
  'film radio fm press report wiki moe locker mom quest beauty hair skin makeup boutique fashion clothing shoes jewelry ' +
  'watch cam observer onl rocks ninja team city town country land estate house homes property realty rentals ' +
  'reviews blackfriday deals sale discount coupons cheap promo bargains zip mov foo nexus dad esq prof phd new how soy ' +
  'meme boo day rsvp channel here ing map search docs drive goog gle google amazon microsoft apple ' +
  'windows azure office aws youtube gmail yahoo bing xbox skype play android chrome firefox mozilla ovh cloudflare ' +
  'tokyo london berlin paris moscow nyc vegas miami amsterdam wien koeln hamburg barcelona madrid quebec ' +
  'eus cymru wales scot bzh swiss irish wtf fail sucks fyi lgbt gay africa lat pub bar cafe pizza ' +
  'restaurant kitchen recipes wine beer vodka coffee tea health care clinic doctor dental hospital pharmacy fit fitness ' +
  'yoga bike cars car auto autos boats yachts motorcycles energy solar green eco earth farm garden flowers pet pets dog vet ' +
  'church bible charity foundation gives ngo ong contact help legal law lawyer attorney ' +
  'consulting management marketing partners properties security protection insure insurance tax taxi limo tours ' +
  'vacations holiday cruises flights hotel hotels camp surf golf tennis soccer football hockey basketball ' +
  'baseball rugby horse fish fishing hunt ski bio dna lab technology engineer engineering industries ' +
  'enterprises international holdings llc corp limited sarl gmbh srl spa associates direct exchange market markets ' +
  'trading broker forex crypto bitcoin nft dao biz family community events events fans free futbol gold golf ' +
  'graphics gripe immo kaufen land lease life lighting limited mba media memorial moda mortgage navy network ' +
  'photography photos place plumbing productions recipes repair report rip run sale salon schule shopping show ' +
  'singles soccer style supplies supply surgery systems tattoo tienda tires today toys training university vision ' +
  'voyage wedding works world wtf zone ventures vote voto vin wiki works');

export const TLDS = new Set(`${CC} ${GENERIC}`.split(/\s+/).filter(Boolean));

// File-name extensions. A two-label token ending in one of these is a file
// name ("update.bin", "readme.txt"); where the extension is also a real TLD
// (zip, mov, sh, py ...) it counts as a domain only in a URL host, after
// "www." or with 3+ labels.
export const FILE_EXTS = new Set(('bin exe dll zip rar 7z gz tgz bz2 xz tar txt pdf doc docx docm xls xlsx xlsm ppt pptx rtf ' +
  'png jpg jpeg gif bmp ico svg webp tif tiff mp3 mp4 mov avi mkv wav js mjs css html htm php asp aspx jsp json xml yml ' +
  'yaml ini cfg conf csv log tmp dat iso img vhd sh bat cmd ps1 psm1 vbs vbe hta wsf py pyc rb jar class apk ipa msi ' +
  'lnk scr sys cab drv ocx cpl so dylib elf deb rpm dmg pkg cpp').split(' '));

export function isKnownTld(tld) {
  const t = String(tld || '').toLowerCase();
  return TLDS.has(t) || /^xn--[a-z0-9-]{2,59}$/.test(t);
}
