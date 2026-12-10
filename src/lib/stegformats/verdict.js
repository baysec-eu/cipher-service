/**
 * The ONE place that turns analyser evidence into a verdict (pure).
 *
 * Analysers never pick a level or score: they return typed evidence, and verdictOf() maps it.
 *
 * Evidence kinds:
 *   validated-payload   an extracted object that passed a structural validator for its type
 *                       (validatePayload in sniff.js) and that the container does not declare
 *   flag                flag-format text, or dictionary-validated text recovered by an extractor
 *   own-format          a verified embed of this tool or of a known tool format (header + checksum / parse)
 *   decoded-signal      a signal decoded cleanly with the decoder's own validation: DTMF digits with regular
 *                       timing, SSTV with a valid VIS header, Morse that reads as words, a modem message with
 *                       valid framing and readable / checksummed content
 *   failed-plausibility a declared object that fails the check for its declared role
 *   statistic           { value, threshold, above, calibration } - counts only when above a calibrated threshold
 *   undeclared-bytes    { size, entropy, printable } - bytes no structure accounts for
 *   structure-note      blocks the format allows (application / private / vendor blocks, extra pictures,
 *                       known trailers, declared media), listed for the analyst
 *
 * Mapping:
 *   validated-payload, flag, own-format, decoded-signal      -> Hit
 *   failed-plausibility; statistic above threshold;
 *   undeclared-bytes >= 1 KB at >= 7.5 bits/byte or
 *   >= 16 B of readable text (printable >= 0.9)              -> Worth a look
 *   anything else (structure-note, statistic below, small)   -> info ("Nothing")
 */
export const EVIDENCE = Object.freeze({
  VALIDATED: 'validated-payload', FLAG: 'flag', OWN: 'own-format', DECODED: 'decoded-signal', FAILED: 'failed-plausibility',
  STATISTIC: 'statistic', UNDECLARED: 'undeclared-bytes', NOTE: 'structure-note',
});
const HIT_KINDS = new Set([EVIDENCE.VALIDATED, EVIDENCE.FLAG, EVIDENCE.OWN, EVIDENCE.DECODED]);

/** One piece of evidence. */
export const ev = (kind, text = '', extra = {}) => ({ kind, text, ...extra });

export const UNDECLARED_MIN = { size: 1024, entropy: 7.5, textSize: 16, printable: 0.9 };

/** Level of one piece of evidence: 'hit' | 'worth' | 'info'. */
export function levelOfEvidence(e) {
  if (!e || !e.kind) return 'info';
  if (HIT_KINDS.has(e.kind)) return 'hit';
  if (e.kind === EVIDENCE.FAILED) return 'worth';
  if (e.kind === EVIDENCE.STATISTIC) return e.above ? 'worth' : 'info';
  if (e.kind === EVIDENCE.UNDECLARED) {
    const big = (e.size || 0) >= UNDECLARED_MIN.size && (e.entropy || 0) >= UNDECLARED_MIN.entropy;
    const text = (e.size || 0) >= UNDECLARED_MIN.textSize && (e.printable || 0) >= UNDECLARED_MIN.printable;
    return big || text ? 'worth' : 'info';
  }
  return 'info';
}

const SCORE = { hit: 90, worth: 50, info: 0 };
/** Verdict of a list of evidence: the strongest level wins. { level, score, top } */
export function verdictOf(evidence) {
  let best = 'info', top = null;
  for (const e of evidence || []) {
    const l = levelOfEvidence(e);
    if (SCORE[l] > SCORE[best] || (!top && l === best)) { best = l; top = e; }
  }
  return { level: best, score: SCORE[best], top };
}
export const VERDICT_WORD = { hit: 'Hit', worth: 'Worth a look', info: 'Nothing' };
