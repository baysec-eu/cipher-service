import React, { useEffect, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { findSecrets, stripSecretsFromSteps } from '../lib/paramSchema.js';
import { lockedWithValue, persistableVars } from '../lib/variablesModel.js';
import './ParamField.css';

// Export and library Save write everything as it is (owner decision: no
// prompt). Only the Share link asks - with or without secrets, default
// without - because a link leaves the tool through other people's hands.

/** Export / library Save: no question, everything is written ('with'). */
export function askAboutSecrets() {
  return Promise.resolve('with');
}
export function forgetSecretsChoice() { /* no remembered choice any more */ }

/**
 * Prepare steps for Save / Export. Resolves { steps, secrets, choice }:
 * steps to write (secrets stripped when chosen), number of secrets written in
 * clear, or null when the user cancelled.
 */
// `vars`: the panel variables; locked ones with a value are asked about with
// the step secrets and left empty "without secrets". Returns `variables` ready
// to write (no ids, files as Base64).
export async function prepareStepsWithSecrets(steps, action = 'save', vars = []) {
  const locked = lockedWithValue(vars).map((v) => ({ variable: v.name, label: `$${v.name}` }));
  const found = [...findSecrets(steps), ...locked];
  const out = (strip) => persistableVars(vars, { stripLocked: strip }).map(({ id, ...v }) => v);
  if (!found.length) return { steps, secrets: 0, choice: 'none', variables: out(false) };
  const choice = await askAboutSecrets(found, action);
  if (choice === 'cancel') return null;
  if (choice === 'without') return { steps: stripSecretsFromSteps(steps), secrets: 0, choice, stripped: found.length, variables: out(true) };
  return { steps, secrets: found.length, choice, variables: out(false) };
}

// ---- Share link review ---------------------------------------------------------
// Secrets (schema and "treat as secret") are always stripped from a share link.
// When anything that remains is long (> 16 chars) or looks like key material,
// the link is shown for review first: steps and every parameter it carries.
const keyLike = (s) => /-----BEGIN |^[0-9a-f]{16,}$/i.test(s) || (/^[A-Za-z0-9+/_-]{16,}={0,2}$/.test(s) && /[0-9]/.test(s));

export function shareLinkReview(steps) {
  const stripped = stripSecretsFromSteps(steps || []);
  const items = [];
  let needsConfirm = false;
  const walk = (list, prefix) => (list || []).forEach((st, i) => {
    const path = `${prefix}${i + 1}`;
    if (!st || typeof st !== 'object') return;
    if (st.kind === 'loop') { items.push({ path, label: st.name || 'loop', params: [] }); walk(st.steps, `${path}.`); return; }
    const params = [];
    for (const [k, v] of Object.entries(st.params || {})) {
      if (v === '' || v === undefined || v === null) continue;
      const s = String(v);
      if (s.length > 16 || keyLike(s.trim())) needsConfirm = true;
      params.push({ name: k, preview: s.length > 40 ? `${s.slice(0, 36)}... (${s.length} chars)` : s });
    }
    items.push({ path, label: st.name || st.id, params });
  });
  walk(stripped, '');
  const secretList = findSecrets(steps || []);
  return { steps: stripped, items, needsConfirm, secrets: secretList.length, secretList };
}

const ShareDialog = ({ review, onDone }) => {
  const okRef = useRef(null);
  useEffect(() => {
    okRef.current?.focus();
    const onKey = (e) => { if (e.key === 'Escape') onDone(null); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onDone]);
  return (
    <div className="secrets-dialog-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onDone(null); }}>
      <div className="secrets-dialog" role="dialog" aria-modal="true" aria-labelledby="share-dialog-title">
        <h4 id="share-dialog-title">The link will contain</h4>
        <ul>
          {review.items.slice(0, 20).map((it) => (
            <li key={it.path}>step {it.path}: {it.label}{it.params.map((p) => <div key={p.name}>&nbsp;&nbsp;{p.name} = {p.preview}</div>)}</li>
          ))}
          {review.items.length > 20 && <li>+{review.items.length - 20} more steps</li>}
        </ul>
        {review.secrets > 0 && (
          <div>Left out by default ({review.secrets}): {review.secretList.slice(0, 6).map((x) => `${x.label} (step ${x.path})`).join(', ')}{review.secretList.length > 6 ? ', ...' : ''}</div>
        )}
        <div>No input, no output.</div>
        <div className="secrets-dialog-actions">
          <button type="button" ref={okRef} className="primary" onClick={() => onDone({ withSecrets: false })}>{review.secrets ? 'Copy link without secrets' : 'Copy link'}</button>
          {review.secrets > 0 && <button type="button" onClick={() => onDone({ withSecrets: true })}>Copy link with secrets</button>}
          <button type="button" onClick={() => onDone(null)}>Cancel</button>
        </div>
      </div>
    </div>
  );
};

/**
 * Share link: resolves { withSecrets } (default false) or null when cancelled.
 * Asks when the recipe holds secrets (with / without, default without) or a
 * value that stays in the link is long or key-like (review).
 */
export function confirmShareLink(steps) {
  const review = shareLinkReview(steps);
  if (!review.needsConfirm && !review.secrets) return Promise.resolve({ withSecrets: false });
  return new Promise((resolve) => {
    const host = document.createElement('div');
    document.body.appendChild(host);
    const root = createRoot(host);
    const done = (r) => { root.unmount(); host.remove(); resolve(r); };
    root.render(<ShareDialog review={review} onDone={done} />);
  });
}
