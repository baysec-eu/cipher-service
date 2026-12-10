import React, { createContext, useEffect, useMemo, useRef, useState } from 'react';
import { Plus, Lock, Unlock, Trash2, ChevronDown, ChevronRight, ClipboardPaste, Upload, Copy, Box } from 'lucide-react';
import {
  newVarId, nextVarName, varNameProblem, parseVarLines, looksLikeHex, looksLikeBase64, varSummary,
} from '../lib/variablesModel.js';
import './VariablesPanel.css';

// Variables available to parameter fields ("$" menu / autocomplete):
// [{ name, secret, computed }]. ParamField (parameters builder) can read it.
export const VariablesContext = createContext({ variables: [] });

// Computed value as text (bytes as hex) and a middle-ellipsis for one line.
const computedText = (c) => {
  const v = c && c.value;
  if (v == null) return '';
  if (v instanceof Uint8Array || (v && v.bytes instanceof Uint8Array)) {
    const b = v instanceof Uint8Array ? v : v.bytes;
    let h = ''; for (let i = 0; i < b.length; i++) h += b[i].toString(16).padStart(2, '0');
    return h;
  }
  return String(v);
};
const middleEllipsis = (s, max) => (s.length <= max ? s : `${s.slice(0, Math.ceil((max - 3) / 2))}...${s.slice(s.length - Math.floor((max - 3) / 2))}`);

// Name field: a draft; Enter / blur renames (and updates every $name reference).
const NameField = ({ v, vars, problem, onCommit }) => {
  const [draft, setDraft] = useState(v.name);
  useEffect(() => { setDraft(v.name); }, [v.name]);
  const nm = draft.trim().replace(/^\$/, '');
  const draftProblem = nm === v.name ? problem : varNameProblem(vars, v.id, nm);
  const commit = () => { if (nm !== v.name && !draftProblem) onCommit(nm); else if (nm !== v.name) setDraft(v.name); };
  return (
    <input className={`vars-name${draftProblem ? ' is-bad' : ''}`} value={draft} aria-label="Variable name" title={draftProblem || `$${v.name} - Enter renames it everywhere`}
      onChange={(e) => setDraft(e.target.value)} onBlur={commit}
      onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); commit(); } if (e.key === 'Escape') setDraft(v.name); }} spellCheck={false} />
  );
};

const FORMATS = [['text', 'Text'], ['hex', 'Hex'], ['base64', 'Base64'], ['file', 'File']];

/**
 * Run variables panel (Linear and Graph). Each row: $name, value with a
 * Text / Hex / Base64 / File control, live summary, secret lock, "used by",
 * delete. "+ Variable" adds one; "Paste" takes name=value lines. Computed
 * variables (stored from step / node outputs) are listed read-only with a
 * "computed" tag and are never persisted.
 */
// variant: 'sticky' (Linear: pinned at the top of the recipe column),
// 'dock' (Graph right column), 'bar' (Graph, narrow: one chip row; the
// rows open as an overlay drawer that never pushes content).
const VariablesPanel = ({ vars, onChange, computed = [], usage = new Map(), collapsed: collapsedProp, onToggleCollapsed: toggleProp, variant = 'dock', onOpenRequest, onRename, onPlaceNode = null }) => {
  const [drawerOpen, setDrawerOpen] = useState(false);
  const rootRef = useRef(null);
  const isBar = variant === 'bar';
  const collapsed = isBar ? !drawerOpen : collapsedProp;
  const onToggleCollapsed = isBar ? () => setDrawerOpen((o) => !o) : toggleProp;
  useEffect(() => {
    if (!isBar || !drawerOpen) return undefined;
    const onKey = (e) => { if (e.key === 'Escape') { e.stopPropagation(); setDrawerOpen(false); } };
    const onDown = (e) => { if (rootRef.current && !rootRef.current.contains(e.target)) setDrawerOpen(false); };
    document.addEventListener('keydown', onKey, true);
    document.addEventListener('mousedown', onDown, true);
    return () => { document.removeEventListener('keydown', onKey, true); document.removeEventListener('mousedown', onDown, true); };
  }, [isBar, drawerOpen]);
  useEffect(() => { if (onOpenRequest) onOpenRequest.current = () => { if (isBar) setDrawerOpen(true); else if (collapsedProp && toggleProp) toggleProp(); }; });
  const [openUsage, setOpenUsage] = useState(null);
  const [copied, setCopied] = useState(null);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteText, setPasteText] = useState('');
  const [confirmDel, setConfirmDel] = useState(null);
  const fileRefs = useRef(new Map());

  // Chips: click copies "$name" (ready for a parameter); drag places a node (Graph).
  const copyRef = (name) => { try { navigator.clipboard.writeText(`$${name}`); } catch { /* ignore */ } setCopied(`$${name}`); setTimeout(() => setCopied(null), 1200); };
  const dragVar = (e, name) => { if (!onPlaceNode) return; try { e.dataTransfer.setData('application/x-cipher-variable', name); e.dataTransfer.effectAllowed = 'copy'; } catch { /* ignore */ } };
  const set = (id, patch) => onChange(vars.map((v) => (v.id === id ? { ...v, ...patch } : v)));
  const add = () => onChange([...vars, { id: newVarId(), name: nextVarName(vars), value: '', format: 'text', secret: false }]);
  const remove = (id) => { onChange(vars.filter((v) => v.id !== id)); setConfirmDel(null); };
  const usedBy = (name) => usage.get(name) || [];
  const readers = (name) => usedBy(name).filter((u) => u.kind === 'reads');
  const computedOnly = useMemo(() => computed.filter((c) => !vars.some((v) => v.name === c.name)), [computed, vars]);

  const onFile = async (id, file) => {
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    set(id, { value: buf, format: 'file', fileName: file.name });
  };

  const header = (
    <div className="vars-header">
      <button type="button" className="vars-toggle" onClick={onToggleCollapsed} aria-expanded={!collapsed} title={collapsed ? 'Show variables' : 'Collapse to one row'}>
        {collapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
        <span className="vars-title">Variables</span>
      </button>
      {collapsed ? (
        <span className="vars-chips" role="list">
          {vars.map((v) => {
            const t = v.value instanceof Uint8Array || v.format === 'file' ? 'file' : (v.format || 'text');
            return (
              <button type="button" role="listitem" key={v.id} className="vars-chip-name" onClick={() => copyRef(v.name)} draggable={!!onPlaceNode} onDragStart={(e) => dragVar(e, v.name)}
                title={`${copied === `$${v.name}` ? 'Copied ' : 'Click: copy '}$${v.name} - ${t}, ${varSummary(v)}${v.secret ? ' - excluded from export and share' : ''}${onPlaceNode ? ' - drag onto the canvas to place it as a node' : ''}`}>
                <span className={`vars-dot t-${t}`} aria-hidden="true" />${v.name}{v.secret && <Lock size={11} aria-label="excluded from export" />}
              </button>
            );
          })}
          {computedOnly.map((c) => (
            <button type="button" role="listitem" key={`c-${c.name}`} className="vars-chip-name is-computed" onClick={() => copyRef(c.name)}
              title={`${copied === `$${c.name}` ? 'Copied ' : 'Click: copy '}$${c.name} - computed (${c.type === 'bytes' ? 'bytes' : 'text'}, ${Number(c.size || 0).toLocaleString('en-US')}): ${middleEllipsis(computedText(c), 200)}`}>
              <span className="vars-dot t-computed" aria-hidden="true" />${c.name}
            </button>
          ))}
          {!vars.length && !computedOnly.length && <span className="vars-count">none</span>}
        </span>
      ) : <span className="vars-count">{vars.length + computedOnly.length}</span>}
      <div className="vars-actions">
        <button type="button" className="recipe-button" onClick={() => { add(); if (collapsed && onToggleCollapsed) onToggleCollapsed(); }} title="Add a variable"><Plus size={13} /> Variable</button>
        {!collapsed && <button type="button" className="recipe-button" onClick={() => setPasteOpen((o) => !o)} title="Add several: one name=value per line"><ClipboardPaste size={13} /> Paste</button>}
      </div>
    </div>
  );

  const cls = `vars-panel v-${variant}${collapsed ? ' is-collapsed' : ''}`;
  if (collapsed) return <div className={cls} ref={rootRef}>{header}</div>;

  const body = (
    <>
      {pasteOpen && (
        <div className="vars-paste">
          <textarea value={pasteText} onChange={(e) => setPasteText(e.target.value)} placeholder="name=value (one per line)" rows={3} spellCheck={false} aria-label="Variables to add, name=value per line" />
          <div className="vars-paste-actions">
            <button type="button" className="recipe-button" onClick={() => { const add2 = parseVarLines(pasteText, vars); onChange([...vars, ...add2]); setPasteText(''); setPasteOpen(false); }}>Add</button>
            <button type="button" className="recipe-button" onClick={() => { setPasteOpen(false); setPasteText(''); }}>Cancel</button>
          </div>
        </div>
      )}
      <div className="vars-list">
        {vars.map((v) => {
          const problem = varNameProblem(vars, v.id, v.name);
          const isFile = v.format === 'file' || v.value instanceof Uint8Array;
          const r = readers(v.name);
          return (
            <div key={v.id} className={`vars-row${v.secret ? ' is-secret' : ''}`}>
              <div className="vars-line">
                <span className="vars-dollar" aria-hidden="true" draggable={!!onPlaceNode} onDragStart={(e) => dragVar(e, v.name)} title={onPlaceNode ? 'Drag onto the canvas to place it as a node' : undefined} style={onPlaceNode ? { cursor: 'grab' } : undefined}>$</span>
                <NameField v={v} vars={vars} problem={problem}
                  onCommit={(nv) => { if (onRename) onRename(v.name, nv); else set(v.id, { name: nv }); }} />
                <div className="vars-formats" role="group" aria-label="Value format">
                  {FORMATS.map(([f, label]) => (
                    <button type="button" key={f} className={(isFile ? 'file' : v.format || 'text') === f ? 'on' : ''} aria-pressed={(isFile ? 'file' : v.format || 'text') === f}
                      onClick={() => {
                        if (f === 'file') { const el = fileRefs.current.get(v.id); if (el) el.click(); return; }
                        set(v.id, { format: f, ...(isFile ? { value: '', fileName: '' } : {}) });
                      }}>{label}</button>
                  ))}
                  <input type="file" hidden ref={(el) => { if (el) fileRefs.current.set(v.id, el); }} onChange={(e) => { onFile(v.id, e.target.files[0]); e.target.value = ''; }} />
                </div>
                <button type="button" className={`vars-icon${v.secret ? ' on' : ''}`} aria-pressed={!!v.secret} title={v.secret ? 'Excluded from export and share - click to include' : 'Exclude from export and share'} aria-label={`${v.secret ? 'Include' : 'Exclude'} $${v.name} ${v.secret ? 'in' : 'from'} export and share`} onClick={() => set(v.id, { secret: !v.secret })}>
                  {v.secret ? <Lock size={13} /> : <Unlock size={13} />}
                </button>
                {onPlaceNode && (
                  <button type="button" className="vars-icon" title={`Place $${v.name} on the canvas as a Variable node (or drag the row's $)`} aria-label={`Place $${v.name} as a node`} onClick={() => onPlaceNode(v.name)}><Box size={13} /></button>
                )}
                <button type="button" className="vars-used" onClick={() => setOpenUsage(openUsage === v.id ? null : v.id)} title="Steps / nodes that read this variable" aria-expanded={openUsage === v.id}>
                  used by {r.length}
                </button>
                {confirmDel === v.id ? (
                  <span className="vars-confirm">
                    <span>{r.length ? `Used by ${r.length} - remove?` : 'Remove?'}</span>
                    <button type="button" className="recipe-button danger" onClick={() => remove(v.id)}>Remove</button>
                    <button type="button" className="recipe-button" onClick={() => setConfirmDel(null)}>Keep</button>
                  </span>
                ) : (
                  <button type="button" className="vars-icon" title="Remove variable" aria-label={`Remove $${v.name}`} onClick={() => (r.length ? setConfirmDel(v.id) : remove(v.id))}><Trash2 size={13} /></button>
                )}
              </div>
              <div className="vars-line vars-value-line">
                {isFile ? (
                  <span className="vars-file"><Upload size={13} /> {v.fileName || 'file'} <button type="button" className="recipe-button" onClick={() => { const el = fileRefs.current.get(v.id); if (el) el.click(); }}>Replace</button></span>
                ) : (
                  <textarea className="vars-value" value={String(v.value || '')} rows={Math.min(4, Math.max(1, Math.ceil(String(v.value || '').length / 60)))} aria-label={`Value of $${v.name}`} spellCheck={false}
                    onChange={(e) => set(v.id, { value: e.target.value })} />
                )}
              </div>
              <div className="vars-line vars-meta">
                <span className="vars-summary">{varSummary(v)}</span>
                {!isFile && (v.format || 'text') === 'text' && looksLikeHex(v.value) && <button type="button" className="vars-chip" onClick={() => set(v.id, { format: 'hex' })}>looks like hex - use Hex</button>}
                {!isFile && (v.format || 'text') === 'text' && looksLikeBase64(v.value) && <button type="button" className="vars-chip" onClick={() => set(v.id, { format: 'base64' })}>looks like Base64 - use Base64</button>}
                {v.secret && !isFile && (v.value === '' || v.value == null) && <span className="vars-tag vars-to-fill">to fill in</span>}
                {problem && <span className="vars-problem">{problem}</span>}
              </div>
              {openUsage === v.id && (
                <ul className="vars-usage">
                  {usedBy(v.name).length ? usedBy(v.name).map((u, i) => <li key={i}>{u.kind === 'writes' ? 'writes' : 'reads'}: {u.where} - {u.label}</li>) : <li>not used yet</li>}
                </ul>
              )}
            </div>
          );
        })}
        {computedOnly.map((c) => (
          <div key={`c-${c.name}`} className="vars-row is-computed">
            <div className="vars-line">
              <span className="vars-dollar" aria-hidden="true">$</span>
              <span className="vars-name-ro">{c.name}</span>
              <span className="vars-tag">computed</span>
              <span className="vars-summary">{c.type === 'bytes' ? 'bytes' : 'text'}, {Number(c.size || 0).toLocaleString('en-US')} {c.type === 'bytes' ? 'bytes' : 'chars'}{c.fingerprint ? ` - ${c.fingerprint}` : ''}</span>
              <span className="vars-used">used by {readers(c.name).length}</span>
            </div>
            <div className="vars-line vars-meta">
              <span className="vars-computed-value" title={computedText(c).length > 2000 ? `${computedText(c).slice(0, 2000)}...` : computedText(c)}>{middleEllipsis(computedText(c), 72)}</span>
              {computedText(c) && (
                <button type="button" className="vars-icon" title={copied === c.name ? 'Copied' : `Copy $${c.name}`} aria-label={`Copy the value of $${c.name}`}
                  onClick={() => { try { navigator.clipboard.writeText(computedText(c)); setCopied(c.name); setTimeout(() => setCopied(null), 1200); } catch { /* ignore */ } }}><Copy size={13} /></button>
              )}
            </div>
          </div>
        ))}
        {!vars.length && !computedOnly.length && <div className="vars-empty">No variables</div>}
      </div>
    </>
  );
  return (
    <div className={cls} ref={rootRef}>
      {header}
      {isBar ? <div className="vars-drawer" role="dialog" aria-label="Variables">{body}</div> : body}
    </div>
  );
};

export default VariablesPanel;

/**
 * "Store output as $name" for a recipe step or a graph node: a chip when set,
 * a small "$" button otherwise; editing shows one input.
 */
export const StoreAsControl = ({ value, onChange, title = 'Store this output as a variable', passThrough, onPassThrough, defaultPassThrough = false }) => {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value || '');
  const [pass, setPass] = useState(!!passThrough);
  const withPass = !!onPassThrough; // onChange(name, passThrough) in one update
  const valid = !draft || /^\$?[A-Za-z_][A-Za-z0-9_]*$/.test(draft);
  const commit = () => {
    if (!valid) return;
    const nm = draft ? draft.replace(/^\$/, '') : '';
    onChange(nm, withPass ? (!!nm && pass) : undefined);
    setEditing(false);
  };
  const open = (e) => { e.stopPropagation(); setDraft(value || ''); setPass(value ? !!passThrough : defaultPassThrough); setEditing(true); };
  if (editing) {
    return (
      <span className="store-as-edit" onClick={(e) => e.stopPropagation()} onMouseDown={(e) => e.stopPropagation()}
        onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) commit(); }}>
        <span>Store output as $</span>
        <input autoFocus className={`store-as-input${valid ? '' : ' is-bad'}`} value={draft.replace(/^\$/, '')} aria-label="Variable name to store the output in"
          onChange={(e) => setDraft(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') commit(); if (e.key === 'Escape') { setDraft(value || ''); setEditing(false); } }} spellCheck={false} />
        {withPass && (
          <label className="store-as-pass" title="The step's output goes into the variable; the next step gets this step's input unchanged">
            <input type="checkbox" checked={pass} onChange={(e) => setPass(e.target.checked)} /> continue with the input
          </label>
        )}
      </span>
    );
  }
  return value ? (
    <button type="button" className="store-as-chip" title={`${title} (click to change)`} onClick={open}>stores ${value}{withPass && passThrough ? ' - passes input on' : ''}</button>
  ) : (
    <button type="button" className="store-as-btn" title={title} aria-label={title} onClick={open}>$</button>
  );
};

/**
 * "Input from $name" for a recipe step or a graph node: the step reads a
 * variable instead of the previous output. A chip when set, a small button
 * otherwise; editing offers the known variables.
 */
export const InputFromControl = ({ value, onChange, title = 'Take this step\'s input from a variable' }) => {
  const ctx = React.useContext(VariablesContext);
  const names = [...new Set(((ctx && ctx.variables) || []).map((v) => v.name))];
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(value || '');
  const valid = !draft || /^\$?[A-Za-z_][A-Za-z0-9_]*$/.test(draft);
  const commit = () => { if (!valid) return; onChange(draft ? draft.replace(/^\$/, '') : ''); setEditing(false); };
  if (editing) {
    return (
      <span className="store-as-edit" onClick={(e) => e.stopPropagation()} onMouseDown={(e) => e.stopPropagation()}
        onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) commit(); }}>
        <span>Input from $</span>
        <input autoFocus list="cipher-input-from-names" className={`store-as-input${valid ? '' : ' is-bad'}`} value={draft.replace(/^\$/, '')} aria-label="Variable to read the input from"
          onChange={(e) => setDraft(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') commit(); if (e.key === 'Escape') { setDraft(value || ''); setEditing(false); } }} spellCheck={false} />
        <datalist id="cipher-input-from-names">{names.map((n) => <option key={n} value={n} />)}</datalist>
      </span>
    );
  }
  return value ? (
    <button type="button" className="store-as-chip input-from-chip" title={`${title} (click to change; empty to use the previous output)`} onClick={(e) => { e.stopPropagation(); setDraft(value); setEditing(true); }}>input ${value}</button>
  ) : (
    <button type="button" className="store-as-btn input-from-btn" title={title} aria-label={title} onClick={(e) => { e.stopPropagation(); setDraft(''); setEditing(true); }}>in$</button>
  );
};
