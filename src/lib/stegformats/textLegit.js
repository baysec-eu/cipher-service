/**
 * Legitimate uses of invisible characters in ordinary text (pure): emoji ZWJ
 * sequences, VS15 / VS16 after emoji bases, keycaps, RGI subdivision flag tag
 * sequences and normal no-break spaces. Only the residue counts as suspicious.
 */
const EP = /\p{Extended_Pictographic}/u;
const EMOJI = /\p{Emoji}/u;
const RGI_TAGS = new Set(['gbeng', 'gbsct', 'gbwls']);
const isMod = (cp) => cp >= 0x1f3fb && cp <= 0x1f3ff;

/** @returns {{ legit: Set<number>, residual: string, reasons: Map<number,string> }} indices are code-point positions */
export function legitInvisibles(text) {
  const cps = Array.from(String(text), (c) => c.codePointAt(0));
  const legit = new Set(), reasons = new Map();
  const ch = (i) => (i >= 0 && i < cps.length ? String.fromCodePoint(cps[i]) : '');
  const prevBase = (i) => { let j = i - 1; while (j >= 0 && (cps[j] === 0xfe0f || cps[j] === 0xfe0e || isMod(cps[j]))) j--; return j; };
  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i];
    if (cp === 0x200d) {
      const a = prevBase(i);
      if (a >= 0 && EP.test(ch(a)) && EP.test(ch(i + 1))) { legit.add(i); reasons.set(i, 'emoji ZWJ sequence'); }
    } else if (cp === 0xfe0f || cp === 0xfe0e) {
      if (i > 0 && (EMOJI.test(ch(i - 1)) || /[0-9#*]/.test(ch(i - 1)))) { legit.add(i); reasons.set(i, 'emoji presentation selector'); }
    } else if (cp === 0x20e3) {
      legit.add(i); reasons.set(i, 'keycap');
    } else if (cp === 0x1f3f4) {
      // Subdivision flag: black flag + tag letters + cancel tag.
      let j = i + 1, tag = '';
      while (j < cps.length && cps[j] >= 0xe0020 && cps[j] <= 0xe007e) { tag += String.fromCharCode(cps[j] - 0xe0000); j++; }
      if (j < cps.length && cps[j] === 0xe007f && RGI_TAGS.has(tag)) { for (let k = i + 1; k <= j; k++) { legit.add(k); reasons.set(k, `flag tag sequence (${tag})`); } i = j; }
    } else if (cp === 0x00a0 || cp === 0x202f) {
      // Normal no-break space: single, between visible characters, not at a line end.
      const p = ch(i - 1), n = ch(i + 1);
      if (p && n && !/\s/u.test(p) && !/\s/u.test(n) && cps[i + 1] !== 0x00a0 && cps[i - 1] !== 0x00a0) { legit.add(i); reasons.set(i, 'no-break space'); }
    }
  }
  const residual = cps.filter((_, i) => !legit.has(i) || !(cps[i] === 0x200d || cps[i] === 0xfe0f || cps[i] === 0xfe0e || cps[i] === 0x00a0 || cps[i] === 0x202f || cps[i] === 0x20e3 || (cps[i] >= 0xe0000 && cps[i] <= 0xe007f))).map((c) => String.fromCodePoint(c)).join('');
  return { legit, residual, reasons, count: legit.size };
}
