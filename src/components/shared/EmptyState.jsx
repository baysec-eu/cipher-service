// Empty state: the action first, "Try a sample" buttons, capabilities in a
// closed disclosure (no paragraphs visible by default).
import React from 'react';
import './shared.css';

/**
 * Props
 *   title         short heading ("Open a file or paste data")
 *   action        the primary control(s), e.g. a FileSource button or a textarea
 *   samples       [{ label, onClick, title }] rendered as "Try a sample" buttons
 *   capabilities  string[] or a node, inside <details> ("What it reads")
 *   capabilitiesLabel  summary text (default "What it reads")
 */
export default function EmptyState({ title, action, samples = [], capabilities, capabilitiesLabel = 'What it reads', className = '', children }) {
  return (
    <div className={`sh-empty ${className}`}>
      {title && <div className="sh-empty-title">{title}</div>}
      {action && <div className="sh-empty-action">{action}</div>}
      {samples.length > 0 && (
        <div className="sh-empty-samples" role="group" aria-label="Try a sample">
          <span className="sh-lab">Try a sample</span>
          {samples.map((s) => <button key={s.label} type="button" className="sh-btn" onClick={s.onClick} title={s.title || s.label}>{s.label}</button>)}
        </div>
      )}
      {children}
      {capabilities && (
        <details className="sh-empty-caps">
          <summary>{capabilitiesLabel}</summary>
          {Array.isArray(capabilities) ? <ul>{capabilities.map((c) => <li key={c}>{c}</li>)}</ul> : capabilities}
        </details>
      )}
    </div>
  );
}
