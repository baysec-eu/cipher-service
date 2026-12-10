// WinAPI details for an imported or tagged function: prototype, parameters,
// documentation status and system call numbers, from the same-origin WinAPI
// data packs (src/lib/winapi). Nothing derived from the analyzed file leaves
// the browser; the WinAPI Search link is only followed when clicked.
import React, { useEffect, useState } from 'react';
import { ExternalLink, X } from 'lucide-react';
import { Note, CopyBtn } from './ui.jsx';

const MATCH_TEXT = {
  'without-AW-suffix': 'matched the name without its A/W suffix',
  'with-W-suffix': 'matched the Unicode (W) variant',
  'with-A-suffix': 'matched the ANSI (A) variant',
  'nt-zw-twin': 'matched the Nt/Zw twin',
};

const hexn = (n) => `0x${n.toString(16).padStart(4, '0')}`;

async function syscallSummary(mod, name) {
  if (!/^(Nt|Zw)[A-Z]/.test(name)) return null;
  const db = await mod.loadSyscalls();
  const rows = [];
  const names = [name, /^Zw/.test(name) ? `Nt${name.slice(2)}` : null].filter(Boolean);
  for (const n of names) {
    for (const table of ['ntoskrnl', 'win32k']) {
      for (const arch of ['x64', 'x86']) {
        for (const { number, builds } of db.numbers(arch, table, n)) {
          for (const r of db.ranges(arch, table, builds)) rows.push({ arch, table, number, label: r.label, via: n !== name ? n : '' });
        }
      }
    }
    if (rows.length) break;
  }
  return rows;
}

/** Provided by the File analyzer when the file can be disassembled: (name) => show the instructions calling it. */
// Windows SDK spellings for the pack's generic type names (*Void -> LPVOID, USize -> SIZE_T, ...).
const SDK_TYPES = { Void: 'VOID', USize: 'SIZE_T', ISize: 'SSIZE_T', U8: 'BYTE', U16: 'WORD', U32: 'DWORD', U64: 'DWORD64', I8: 'CHAR', I16: 'SHORT', I32: 'INT', I64: 'LONGLONG', Bool: 'BOOL', F32: 'FLOAT', F64: 'DOUBLE', Char: 'CHAR', WChar: 'WCHAR' };
const SDK_PTR = { Void: 'LPVOID', U8: 'LPBYTE', U16: 'LPWORD', U32: 'LPDWORD', U64: 'PDWORD64', USize: 'PSIZE_T', I32: 'LPINT', I64: 'PLONGLONG', Bool: 'LPBOOL', Char: 'LPSTR', WChar: 'LPWSTR' };
export function sdkTypes(t) {
  return String(t || '')
    .replace(/\*\*([A-Za-z_]\w*)/g, (m, x) => `${SDK_PTR[x] || (/^[A-Z][A-Z0-9_]+$/.test(x) ? `LP${x}` : `${SDK_TYPES[x] || x}*`)}*`)
    .replace(/\*([A-Za-z_]\w*)/g, (m, x) => SDK_PTR[x] || (/^[A-Z][A-Z0-9_]+$/.test(x) ? `LP${x}` : `${SDK_TYPES[x] || x}*`))
    .replace(/\b(Void|USize|ISize|U8|U16|U32|U64|I8|I16|I32|I64|Bool|F32|F64|WChar)\b/g, (m) => SDK_TYPES[m] || m);
}

export const CallSitesContext = React.createContext(null);

export function ApiDetail({ name, module, onClose, onCallSites }) {
  const ctxCallSites = React.useContext(CallSitesContext);
  const showSites = onCallSites || (ctxCallSites ? () => ctxCallSites(name) : null);
  const [state, setState] = useState({ loading: true });
  useEffect(() => {
    let live = true;
    setState({ loading: true });
    (async () => {
      try {
        const mod = await import('../../lib/winapi/winapiData.js');
        const sigs = await mod.lookupFunction(name, module || undefined);
        const sys = await syscallSummary(mod, sigs[0] ? sigs[0].name : name).catch(() => null);
        if (live) setState({ sigs, sys, fmt: mod.formatPrototype, date: mod.PACK_DATE });
      } catch (e) {
        if (live) setState({ error: String(e && e.message ? e.message : e) });
      }
    })();
    return () => { live = false; };
  }, [name, module]);
  const link = `https://winapi.baysec.eu/?q=${encodeURIComponent(name)}`;
  return (
    <div className="fa-api" role="region" aria-label={`WinAPI details for ${name}`}>
      <div className="fa-api-head">
        <strong className="mono">{module ? `${module}!` : ''}{name}</strong>
        <a className="fa-rep" href={link} target="_blank" rel="noopener noreferrer" title="Opens winapi.baysec.eu with only the function name in the link">Open in WinAPI Search<ExternalLink size={9} /></a>
        {showSites && <button type="button" className="fa-copy" onClick={showSites} title="List the instructions that call this function (Disassembly tab)">Call sites</button>}
        {onClose && <button type="button" className="fa-copy" onClick={onClose} title="Close"><X size={11} /></button>}
      </div>
      {state.loading && <p className="fa-pending"><span className="fa-spin" />Looking up</p>}
      {state.error && <div className="fa-errbox">{`WinAPI data could not be loaded: ${state.error}`}</div>}
      {state.sigs && !state.sigs.length && <Note>Not in the WinAPI dataset.</Note>}
      {state.sigs && state.sigs.map((s, i) => (
        <div key={i} className="fa-api-sig">
          <div className="fa-api-meta">
            <span className="fa-chip">{s.moduleName || s.module}</span>
            <span className={`fa-chip ${s.documented ? 'ok' : 'warn'}`}>{s.documented ? 'documented' : 'undocumented'}</span>
            {s.matchedAs && s.matchedAs !== 'exact' && <span className="fa-dim">{MATCH_TEXT[s.matchedAs] || s.matchedAs}</span>}
          </div>
          <div className="fa-api-proto"><code>{sdkTypes(state.fmt(s))}</code><CopyBtn small text={sdkTypes(state.fmt(s))} label="" title="Copy prototype" /></div>
          {s.truncated && <Note>Signature incomplete.</Note>}
          {s.params.length > 0 && (
            <table className="fa-api-params">
              <thead><tr><th>#</th><th>Annotations</th><th>Type</th><th>Name</th></tr></thead>
              <tbody>{s.params.map((p, j) => <tr key={j}><td>{j + 1}</td><td className="mono">{(p.annotations || []).join(' ')}</td><td className="mono">{sdkTypes(p.type)}</td><td className="mono">{p.name}</td></tr>)}</tbody>
            </table>
          )}
          {s.params.length === 0 && !s.truncated && <Note>No parameters.</Note>}
        </div>
      ))}
      {state.sys && state.sys.length > 0 && (
        <div className="fa-api-sig">
          <div className="fa-mini-head">System call numbers{state.sys[0].via ? ` (via ${state.sys[0].via})` : ''}</div>
          <table className="fa-api-params">
            <thead><tr><th>Arch</th><th>Table</th><th>Number</th><th>Builds</th></tr></thead>
            <tbody>{state.sys.map((r, j) => <tr key={j}><td>{r.arch}</td><td>{r.table}</td><td className="mono">{`${hexn(r.number)} (${r.number})`}</td><td>{r.label}</td></tr>)}</tbody>
          </table>
        </div>
      )}
      {state.sys && state.sys.length === 0 && /^(Nt|Zw)[A-Z]/.test(name) && <Note>No system call number recorded for this name.</Note>}
    </div>
  );
}

/** A function name chip that opens its WinAPI details when clicked. */
export function ApiChip({ name, module, tone, title, active, onPick }) {
  return (
    <button
      type="button"
      className={`fa-chip fa-chip-btn ${tone || ''} ${active ? 'active' : ''}`}
      title={title ? `${title} - click for the WinAPI details` : 'Click for the WinAPI details'}
      aria-expanded={!!active}
      onClick={() => onPick(active ? null : { name, module })}
    >
      {name}
    </button>
  );
}
