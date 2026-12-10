// One verdict scale for every view.
//   risk:      High / Medium / Low / Info
//   detector:  Found / Not found / Inconclusive
// normalizeVerdict() maps the words the views use today onto it.

export const VERDICTS = {
  high: { label: 'High', scale: 'risk', rank: 0 },
  medium: { label: 'Medium', scale: 'risk', rank: 1 },
  low: { label: 'Low', scale: 'risk', rank: 2 },
  info: { label: 'Info', scale: 'risk', rank: 3 },
  found: { label: 'Found', scale: 'detector', rank: 0 },
  inconclusive: { label: 'Inconclusive', scale: 'detector', rank: 1 },
  'not-found': { label: 'Not found', scale: 'detector', rank: 2 },
};

const SYNONYMS = {
  critical: 'high', severe: 'high', danger: 'high', dangerous: 'high', error: 'high',
  warning: 'medium', warn: 'medium', moderate: 'medium', suspicious: 'medium',
  minor: 'low', notice: 'low',
  information: 'info', informational: 'info', note: 'info', none: 'info',
  detected: 'found', hit: 'found', certain: 'found', verified: 'found', yes: 'found', likely: 'found',
  possible: 'inconclusive', maybe: 'inconclusive', unknown: 'inconclusive', 'worth a look': 'inconclusive', elevated: 'inconclusive',
  clean: 'not-found', nothing: 'not-found', 'not found': 'not-found', notfound: 'not-found', no: 'not-found', negative: 'not-found',
};

/** 'HIGH', 'critical', 'detected', 'clean' ... -> a VERDICTS key, or 'info' when unknown. */
export function normalizeVerdict(v) {
  const k = String(v == null ? '' : v).trim().toLowerCase().replace(/_/g, ' ');
  if (VERDICTS[k]) return k;
  if (VERDICTS[k.replace(/\s+/g, '-')]) return k.replace(/\s+/g, '-');
  return SYNONYMS[k] || 'info';
}

/** Sentence-case label for any verdict word. */
export const verdictLabel = (v) => VERDICTS[normalizeVerdict(v)].label;
