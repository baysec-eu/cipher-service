/**
 * Small language evidence model for ranking decodings and mojibake repairs.
 * Additive score in absolute units so candidates of the same text can be
 * compared: common letters of the detected language and common words add
 * evidence; rare letters, symbols inside words, control / private-use /
 * replacement characters, stray combining marks and script mixing subtract.
 */

// Accented / non-ASCII letters per language (lowercase).
export const ALPHABETS = {
  pl: 'ąćęłńóśźż', de: 'äöüß', fr: 'àâæçéèêëîïôœùûüÿ', es: 'áéíóúñü', pt: 'áâãàçéêíóôõú', it: 'àèéìíîòóùú',
  cs: 'áčďéěíňóřšťúůýž', sk: 'áäčďéíĺľňóôŕšťúýž', hu: 'áéíóöőúüű', ro: 'ăâîșțşţ', tr: 'çğıöşüi̇', nl: 'éëïöü',
  da: 'æøåé', sv: 'åäöé', fi: 'äöå', lt: 'ąčęėįšųūž', lv: 'āčēģīķļņšūž', et: 'äöõüšž', hr: 'čćđšž', is: 'áðéíóúýþæö',
  ru: 'абвгдеёжзийклмнопрстуфхцчшщъыьэюя', uk: 'абвгґдеєжзиіїйклмнопрстуфхцчшщьюя', bg: 'абвгдежзийклмнопрстуфхцчшщъьюя',
  el: 'αάβγδεέζηήθιίϊΐκλμνξοόπρσςτυύϋΰφχψωώ',
  vi: 'àáâãèéêìíòóôõùúýăđĩũơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ',
};
const ALPHA_SETS = Object.fromEntries(Object.entries(ALPHABETS).map(([k, v]) => [k, new Set([...v])]));
const ANY_COMMON = new Set(Object.values(ALPHABETS).join(''));

// Frequent short words per language (lowercase).
const WORDS = {
  en: 'the and of to in is that for it with as was on be are this by not or have from at which but you all they an were has had its will can if one there we been their more do no so said what out who up about into than them only other new some could time these two may then first any my now such like our over man me even most made after also did many before must through back years where much your way well down should because each just those people how too little state good very make world still own see men work long get here between both life being under never day same another know while last might us great old year off come since against go came right used take three',
  pl: 'i w z na nie się to jest że do jak co po za od ale tak ten jego czy już przez dla są być może tym oraz który która które jako o a lub bo by go jej mi mnie ich tylko jeszcze bardzo teraz gdy tu tam także proszę dni dzień środę roku',
  de: 'der die und das ist nicht ein eine zu den von mit sich auf für im dem des als auch es an er so dass sie nach wird bei einer um am sind noch wie einem über einen aus aber hat wir nur oder ich vor zur bis mehr durch man',
  fr: 'le la les et des un une est du en que pour dans pas qui sur au avec il elle ce se ne sont par plus à où ou mais nous vous ils été être déjà comme tout son sa ses leur cette',
  es: 'el los las por con una del se lo como más pero sus le ya o este sí porque esta entre cuando muy sin sobre también me hasta hay donde quien desde todo nos durante uno les ni contra ese eso ante ellos esto mí antes qué yo otro él año en de la que y a un es',
  pt: 'o os as um uma do da dos das em no na nos nas por para com não é que se mais mas como foi ao ele ela são também já está muito isso pelo pela entre',
  it: 'il lo la i gli le di che è e un una per non del della in con si da sono al alla anche come più ma questo ha nel dei',
  cs: 'a je se na v to že s z o do i ve jsem jako by k za ale pro tak co už jen mi kde',
  sk: 'a je sa na v to že s z o do aj vo som ako by k za ale pre tak čo už',
  ru: 'и в не на что я с он как это по но из к у за от то все она так его да же вы мы ты ещё уже был была были когда только или хорошо дела',
  uk: 'і в не на що я з він як це по але з до у за від то все вона так його та же ви ми',
  tr: 've bir bu da de için ile çok mi ne daha gibi ama değil o ben sen biz',
  nl: 'de het een en van in is dat op te zijn met voor niet aan er ook als bij door',
  hu: 'a az és hogy nem is egy meg van de ez már csak még mint',
  ro: 'și în de la cu pe nu un o este din că pentru care sau',
  sv: 'och i att det som en på är av för med till den har de inte om',
  lt: 'ir yra kad su į iš ne bet tai jis ji',
};
const WORD_SETS = Object.fromEntries(Object.entries(WORDS).map(([k, v]) => [k, new Set(v.split(' '))]));

// Most frequent Chinese characters (simplified and shared forms).
const COMMON_HAN = new Set([...'的一是不了人我在有他这中大来上国个到说们为子和你地出道也时年得就那要下以生会自着去之过家学对可她里后小么心多天而能好都然没日于起还发成事只作当想看文无开手十用主行方又如前所本见经头面公同三已老从动两长知民样现分将外但身些与高意进把法此实回二理美点月明其种声全工己话儿者向情部正名定女问力机给等几很业最间新什打便位因重被走电四第门相次东政海口使教西再平真听世气信北少关并内加化由却代军产入先山五太水万市眼体别处总才场师书比住员九笑性通目华报立马命张活难神数件安表原车白应路期叫死常提感金何更反合放做系计或司利受光王果亲界及今京务制解各任至清物台象记边共风战干接它许八特觉望直服毛林题建南度统色字请交爱让认算论百吃义科怎元社术结六功指思非流每青管夫连远资队跟带花快条院变联言权往展该领传近留红治决周保达办运武半候七必城父强步完革深区即求品士转量空甚众技轻程告江语英基派满式李息写呢识极令黄德收脸钱党倒未持取设始版双历越史商千片容研像找友孩站广改议形委早房音火际则首单据导影失拿网香似斯专石若兵弟谁校读志飞观争究包组造落视济喜离虽坏兴切团怕陈米备讲照局存顾易紧乐级温微河类根养环待卫推依速哪布县會說們這來時過還發與點傷體議']);
const VOWEL_RE = /[aeiouyąęóàáâãäåèéêëìíîïòôõöùúûüýÿůěąėįųūāēīōõőűаеёиоуыэюяіїєαάεέηήιίοόυύωώ]/iu;
const isCombining = (cp) => (cp >= 0x300 && cp <= 0x36f);
const isControl = (cp) => (cp < 0x20 && cp !== 9 && cp !== 10 && cp !== 13) || (cp >= 0x7f && cp < 0xa0);
const isPua = (cp) => (cp >= 0xe000 && cp <= 0xf8ff) || (cp >= 0xf0000);
const COMMON_PUNCT = new Set([...'“”‘’„–—…«»€£¥©°±·•′″¿¡§®™‰½¼¾×÷   ']);
const CJK_PUNCT = new Set([...'、。・「」『』（）！？：；，．〜ー']);
const isEmoji = (cp) => (cp >= 0x1f300 && cp <= 0x1faff) || (cp >= 0x2600 && cp <= 0x27bf) || cp === 0xfe0f || cp === 0x200d;
const RARE_SYMBOLS =/[¤¦¨ª¬­¯²³´µ¶¸¹ºƒˆˇ˘˙˛˜˝†‡‹›™√∞≈≠≤≥∂∆∏∑∫Ωπ◊ıðþÞÐ]/;

export function scriptOf(cp) {
  if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a) || (cp >= 0xc0 && cp <= 0x24f && cp !== 0xd7 && cp !== 0xf7) || (cp >= 0x1e00 && cp <= 0x1eff)) return 'Latin';
  if (cp >= 0x400 && cp <= 0x52f) return 'Cyrillic';
  if (cp >= 0x370 && cp <= 0x3ff) return 'Greek';
  if (cp >= 0x5d0 && cp <= 0x5ea) return 'Hebrew';
  if (cp >= 0x591 && cp <= 0x5c7) return 'HebrewMark';
  if ((cp >= 0x621 && cp <= 0x64a) || (cp >= 0x671 && cp <= 0x6d3)) return 'Arabic';
  if (cp >= 0x64b && cp <= 0x652) return 'ArabicMark';
  if (cp >= 0xe01 && cp <= 0xe2e) return 'Thai';
  if ((cp >= 0xe30 && cp <= 0xe4e)) return 'ThaiMark';
  if (cp >= 0x3040 && cp <= 0x30ff) return 'Kana';
  if (cp >= 0xff66 && cp <= 0xff9f) return 'HalfKana';
  if (cp >= 0xac00 && cp <= 0xd7a3) return 'Hangul';
  if (cp >= 0x4e00 && cp <= 0x9fff) return 'Han';
  if (cp >= 0x3400 && cp <= 0x4dbf) return 'HanExtA';
  if (cp >= 0xf900 && cp <= 0xfaff) return 'HanCompat';
  return null;
}

/** Detect the most likely language from words and letters. */
export function detectLanguage(text) {
  const words = text.toLowerCase().match(/\p{L}+/gu) || [];
  const scores = {};
  for (const L of Object.keys(ALPHA_SETS)) scores[L] = 0;
  for (const L of Object.keys(WORD_SETS)) scores[L] = scores[L] || 0;
  for (const w of words) for (const L in WORD_SETS) if (WORD_SETS[L].has(w)) scores[L] += 3;
  for (const ch of text.toLowerCase()) {
    if (ch.charCodeAt(0) < 0x80) continue;
    for (const L in ALPHA_SETS) if (ALPHA_SETS[L].has(ch)) scores[L] += 1;
  }
  let best = null, bv = 0;
  for (const [L, v] of Object.entries(scores)) if (v > bv) { bv = v; best = L; }
  return best;
}

/**
 * Additive language-evidence score of a string.
 * @returns {{ score: number, lang: string|null, notes: string[] }}
 */
export function languageScore(text, lang = undefined) {
  const L = lang === undefined ? detectLanguage(text) : lang;
  const globalAlpha = L && ALPHA_SETS[L] ? ALPHA_SETS[L] : null;
  // per-sentence language so mixed-language text scores each part against its own alphabet
  const sentAlpha = [];
  {
    let pos = 0;
    for (const part of text.split(/([.!?|\n]+)/)) {
      const n = [...part].length;
      const pl = /[^\x00-\x7f]/.test(part) ? detectLanguage(part) : null;
      const a = pl && ALPHA_SETS[pl] ? ALPHA_SETS[pl] : null;
      for (let k = 0; k < n; k++) sentAlpha[pos + k] = a;
      pos += n;
    }
  }
  let score = 0, rare = 0, bad = 0, sym = 0, mix = 0;
  const chars = [...text];
  // word plausibility for alphabetic scripts: a vowel (words over 3 letters) and a normal case pattern
  const wordOkAt = [];
  {
    let i = 0;
    while (i < chars.length) {
      if (!/\p{L}/u.test(chars[i])) { i++; continue; }
      let j = i;
      while (j < chars.length && /\p{L}/u.test(chars[j])) j++;
      const w = chars.slice(i, j).join('');
      if (/^[\p{Script=Latin}\p{Script=Cyrillic}\p{Script=Greek}]+$/u.test(w)) {
        const caseOk = w === w.toLowerCase() || w === w.toUpperCase() || w === w[0] + w.slice(1).toLowerCase();
        const ok = caseOk && (j - i <= 3 || VOWEL_RE.test(w));
        for (let k = i; k < j; k++) wordOkAt[k] = ok;
      }
      i = j;
    }
  }
  for (let i = 0; i < chars.length; i++) {
    const ch = chars[i];
    const cp = ch.codePointAt(0);
    if (cp < 0x80) continue;
    if (cp === 0xfffd || isControl(cp) || isPua(cp)) { score -= 6; bad++; continue; }
    const lower = ch.toLowerCase();
    const sc = scriptOf(cp);
    if (isCombining(cp)) {
      const prev = chars[i - 1] || '';
      // a combining mark is fine only if it composes with the previous letter
      if ((prev + ch).normalize('NFC').length === 1) score += 0.5; else { score -= 3; rare++; }
      continue;
    }
    if (sc === 'Latin' || sc === 'Cyrillic' || sc === 'Greek') {
      const alpha = sentAlpha[i] || globalAlpha;
      const wordOk = wordOkAt[i] !== false;
      if (alpha && alpha.has(lower)) score += wordOk ? 2 : -1;
      else if (ANY_COMMON.has(lower)) score += wordOk ? 0.3 : -1;
      else { score -= 3; rare++; }
      if (sc === 'Greek' && ch === '\u03c2') { const nx = chars[i + 1]; if (nx && /\p{L}/u.test(nx)) score -= 3; }
      // case anomaly: uppercase accented letter directly after a lowercase letter
      const prev = chars[i - 1];
      if (prev && ch !== lower && /\p{Ll}/u.test(prev)) { score -= 2; mix++; }
      // script switch inside a word
      if (prev && /\p{L}/u.test(prev)) { const ps = scriptOf(prev.codePointAt(0)); if (ps && ps !== sc && !(ps === 'Latin' && prev.charCodeAt(0) < 0x80 && sc === 'Latin')) { score -= 4; mix++; } }
      continue;
    }
    if (sc === 'Hebrew' && '\u05da\u05dd\u05df\u05e3\u05e5'.includes(ch)) { const nx = chars[i + 1]; if (nx && scriptOf(nx.codePointAt(0)) === 'Hebrew') score -= 3; }
    if (sc === 'Thai' || sc === 'ThaiMark') {
      // leading vowels must precede a consonant; tone marks and above/below vowels must follow one
      if (cp >= 0xe40 && cp <= 0xe44) { const nx = chars[i + 1]; if (!nx || scriptOf(nx.codePointAt(0)) !== 'Thai') score -= 3; }
      if (cp === 0xe3f) { score -= 3; }
    }
    if (sc === 'Han' && COMMON_HAN.has(ch)) score += 1.5;
    if (sc) { // other scripts: consistent letters count as evidence
      score += sc === 'Han' ? 1 : 2;
      if (sc === 'ThaiMark') { const p = chars[i - 1]; if (!p || scriptOf(p.codePointAt(0)) !== 'Thai' && scriptOf(p.codePointAt(0)) !== 'ThaiMark') score -= 3; }
      if (sc === 'HanExtA' || sc === 'HanCompat' || sc === 'HalfKana') score -= 1.5;
      continue;
    }
    // symbols and punctuation
    const prev = chars[i - 1] || '', next = chars[i + 1] || '';
    const inWord = /\p{L}/u.test(prev) && /\p{L}/u.test(next);
    if (COMMON_PUNCT.has(ch) || CJK_PUNCT.has(ch)) {
      if (inWord && !'\u2019\u00a0'.includes(ch)) { score -= 2; sym++; }
      else if ('\u20ac\u00a3\u00a5\u00a9\u00ae\u00a7\u00b0\u00b1'.includes(ch) && /\p{L}/u.test(next)) { score -= 2; sym++; }
      continue;
    }
    if (isEmoji(cp)) continue;
    if ((cp >= 0x2500 && cp <= 0x25ff) || RARE_SYMBOLS.test(ch)) { score -= 3; sym++; continue; }
    // anything else outside the common scripts and punctuation (other scripts, technical symbols)
    score -= 3; sym++;
  }
  // a word whose accented letters belong to no single language (e.g. "üòÄ") is a decoding artefact
  for (const w of text.toLowerCase().match(/\p{L}+/gu) || []) {
    const acc = [...new Set([...w].filter((c) => c.charCodeAt(0) >= 0xc0 && scriptOf(c.codePointAt(0)) === 'Latin'))];
    if (acc.length < 2) continue;
    if (!Object.values(ALPHA_SETS).some((set) => acc.every((c) => set.has(c)))) { score -= 3; mix++; }
  }
  // common words of the detected language
  if (L && WORD_SETS[L]) {
    const words = text.toLowerCase().match(/\p{L}+/gu) || [];
    for (const w of words) if (WORD_SETS[L].has(w) && /[^\x00-\x7f]/.test(w)) score += 1.5;
  }
  const notes = [];
  if (L) notes.push('language ' + L);
  if (rare) notes.push(`${rare} rare letters`);
  if (sym) notes.push(`${sym} unusual symbols`);
  if (bad) notes.push(`${bad} control/replacement`);
  if (mix) notes.push(`${mix} case/script anomalies`);
  return { score: Math.round(score * 100) / 100, lang: L, notes };
}
