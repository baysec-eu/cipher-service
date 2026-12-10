// A result line: verdict chip + title + one-line observation + actions.
// One scale everywhere: High / Medium / Low / Info (risk) and
// Found / Not found / Inconclusive (detectors).
import React from 'react';
import CopySaveSend from './CopySaveSend.jsx';
import { normalizeVerdict, VERDICTS } from '../../lib/shared/verdict.js';
import './shared.css';

/** Verdict chip. verdict: any verdict word ('high', 'HIGH', 'critical', 'detected', 'clean' ...). */
export function VerdictChip({ verdict, title }) {
  const k = normalizeVerdict(verdict);
  return <span className={`sh-chip v-${k}`} title={title}>{VERDICTS[k].label}</span>;
}

/**
 * Props
 *   verdict       verdict word (normalised; see src/lib/shared/verdict.js)
 *   title         short observation, e.g. "Expired 13 h ago"
 *   observation   one more line of detail (single line, full text in the tooltip)
 *   onSelect      click on the row (e.g. go to the node / offset); the row becomes a button
 *   copy, save, send   as in CopySaveSend (shown on the right)
 *   children      extra actions after Send to
 */
export default function ResultRow({ verdict, title, observation, onSelect, selectLabel, copy, save, send, children, className = '' }) {
  const k = normalizeVerdict(verdict);
  const body = (
    <>
      <VerdictChip verdict={k} />
      <span className="sh-row-title">{title}</span>
      {observation && <span className="sh-row-obs" title={observation}>{observation}</span>}
    </>
  );
  const hasActions = copy != null || save || send || children;
  return (
    <div className={`sh-row v-${k} ${className}`}>
      {onSelect
        ? <button type="button" className="sh-row-main" onClick={onSelect} title={selectLabel || observation || title}>{body}</button>
        : <div className="sh-row-main">{body}</div>}
      {hasActions && <CopySaveSend copy={copy} save={save} send={send} compact>{children}</CopySaveSend>}
    </div>
  );
}
