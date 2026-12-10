/**
 * Text steganography workspace: invisible characters made visible, and the
 * catalogue's text-stego decoders / detectors run automatically.
 */

import React, { useMemo, useState } from 'react';
import {
  vsSmuggleDecode, unicodeTagsDecode, zeroWidthDecode, bidiTrojanDetect, confusablesDetect, unicodeStegoDetect,
} from '../lib/security/unicodeStego.js';
import { whitespaceStegoDecode } from '../lib/steganography/stegFormats.js';
import { RawBytesTools } from './StegoStructurePanel.jsx';
import { TabbedWorkspace, ToolCard, TextResult, Verdict, Seg, fmtInt } from './StegoShared.jsx';
import { tabsFor } from './StegoRegistry.js';
import { libTabFor } from './StegoReport.jsx';
import { TextDecodersCards } from './StegoPixelPanels.jsx';
import { legitInvisibles } from '../lib/stegformats/textLegit.js';
import { plural } from './StegoReport.jsx';

// Character classes worth flagging in text.
const CLASSES = [
  { id: 'zw', label: 'Zero-width', test: (cp) => [0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x180e, 0x200e, 0x200f].includes(cp), mark: (cp) => ({ 0x200b: 'ZWSP', 0x200c: 'ZWNJ', 0x200d: 'ZWJ', 0x2060: 'WJ', 0xfeff: 'BOM', 0x180e: 'MVS', 0x200e: 'LRM', 0x200f: 'RLM' }[cp]) },
  { id: 'tag', label: 'Unicode tags', test: (cp) => cp >= 0xe0000 && cp <= 0xe007f, mark: (cp) => `TAG ${cp - 0xe0000 >= 32 && cp - 0xe0000 < 127 ? String.fromCharCode(cp - 0xe0000) : (cp - 0xe0000).toString(16)}` },
  { id: 'vs', label: 'Variation selectors', test: (cp) => (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef), mark: (cp) => `VS${cp >= 0xe0100 ? cp - 0xe0100 + 17 : cp - 0xfe00 + 1}` },
  { id: 'bidi', label: 'Bidi controls', test: (cp) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069), mark: (cp) => `BIDI ${cp.toString(16)}` },
  { id: 'space', label: 'Unusual spaces', test: (cp) => [0x00a0, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x202f, 0x205f, 0x3000].includes(cp), mark: (cp) => `SP ${cp.toString(16)}` },
];

function scan(text, legit) {
  const counts = Object.fromEntries(CLASSES.map((c) => [c.id, 0]));
  let trailing = 0, i = 0;
  for (const ch of text) { const cp = ch.codePointAt(0); if (!legit.has(i)) { for (const c of CLASSES) if (c.test(cp)) { counts[c.id]++; break; } } i++; }
  for (const line of text.split('\n')) { const m = /[ \t]+$/.exec(line.replace(/\r$/, '')); if (m) trailing += m[0].length; }
  return { counts, trailing };
}

/** Generic invisible bit stream: any two zero-width symbols as 0/1, both orders. */
function genericZeroWidth(text) {
  const syms = [...text].filter((ch) => [0x200b, 0x200c, 0x200d, 0x2060, 0xfeff].includes(ch.codePointAt(0)));
  const distinct = [...new Set(syms)];
  if (distinct.length < 2) return [];
  const out = [];
  for (const [a, b] of [[distinct[0], distinct[1]], [distinct[1], distinct[0]]]) {
    const bits = syms.filter((s) => s === a || s === b).map((s) => (s === b ? 1 : 0));
    const bytes = new Uint8Array(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length * 8; i++) bytes[i >> 3] |= bits[i] << (7 - (i & 7));
    const txt = new TextDecoder().decode(bytes);
    const name = (ch) => ({ 0x200b: 'ZWSP', 0x200c: 'ZWNJ', 0x200d: 'ZWJ', 0x2060: 'WJ', 0xfeff: 'BOM' }[ch.codePointAt(0)]);
    out.push({ label: `${name(a)} = 0, ${name(b)} = 1`, text: txt });
  }
  return out;
}

function Visualised({ text, legit }) {
  const [mode, setMode] = useState('marked');
  const parts = useMemo(() => {
    const out = [];
    let buf = '', i = 0;
    for (const ch of text) {
      const cp = ch.codePointAt(0);
      const c = legit.has(i) ? null : CLASSES.find((k) => k.test(cp));
      i++;
      if (c) { if (buf) out.push(buf); buf = ''; out.push({ cls: c.id, label: c.mark(cp) }); } else buf += ch;
    }
    if (buf) out.push(buf);
    return out;
  }, [text]);
  const lines = useMemo(() => text.split('\n'), [text]);
  return (
    <ToolCard title="Text with hidden characters shown" actions={<Seg small value={mode} onChange={setMode} options={[{ value: 'marked', label: 'Invisible chars' }, { value: 'trailing', label: 'Trailing whitespace' }]} />}>
      <div className="sa-textview">
        {mode === 'marked'
          ? parts.map((p, i) => (typeof p === 'string' ? <span key={i}>{p}</span> : <span key={i} className={`sa-mark ${p.cls}`}>{p.label}</span>))
          : lines.map((l, i) => {
            const m = /[ \t]+$/.exec(l);
            const body = m ? l.slice(0, m.index) : l;
            return <div key={i}>{body}{m && <span className="sa-mark space">{m[0].replace(/ /g, '.').replace(/\t/g, 'T')}</span>}</div>;
          })}
      </div>
    </ToolCard>
  );
}

function Decoders({ text }) {
  const results = useMemo(() => {
    const run = (label, fn) => { try { return { label, out: fn() }; } catch (e) { return { label, error: e.message }; } };
    const ws = whitespaceStegoDecode(text);
    return [
      run('Zero-width binary (this tool: ZWSP / ZWNJ, ZWJ between bytes)', () => zeroWidthDecode(text)),
      ...genericZeroWidth(text).map((g) => ({ label: `Zero-width bit stream (${g.label})`, out: g.text })),
      run('Unicode tags (invisible ASCII)', () => unicodeTagsDecode(text)),
      run('Variation selectors (one byte per selector)', () => vsSmuggleDecode(text)),
      { label: 'Trailing whitespace (space = 0, tab = 1)', out: /^\(no trailing/.test(ws) ? '' : ws },
    ];
  }, [text]);
  return (
    <div className="sa-stack">
      {results.map((r) => (
        <ToolCard key={r.label} title={r.label}>
          {r.error ? <p className="sa-muted">{r.error}</p>
            : r.out ? <TextResult text={r.out} filename="decoded.txt" rows={3} /> : <p className="sa-muted">Nothing found.</p>}
        </ToolCard>
      ))}
    </div>
  );
}

function Detectors({ text }) {
  const r = useMemo(() => ({
    summary: unicodeStegoDetect(text),
    bidi: bidiTrojanDetect(text),
    conf: confusablesDetect(text, 'report'),
  }), [text]);
  return (
    <div className="sa-stack">
      <ToolCard title="Invisible-character summary"><TextResult text={r.summary} filename="unicode_detect.txt" rows={5} /></ToolCard>
      <ToolCard title="Look-alike characters (homoglyphs)"><TextResult text={r.conf} filename="homoglyphs.txt" rows={5} /></ToolCard>
      <ToolCard title="Bidi control characters"><TextResult text={r.bidi} filename="bidi.txt" rows={4} /></ToolCard>
    </div>
  );
}

export default function StegoTextAnalysis({ analysis }) {
  const text = analysis.text || '';
  const base = (analysis.name || 'text').replace(/\.[^.]+$/, '');
  // Emoji ZWJ sequences, presentation selectors, RGI flag tags and normal no-break spaces are not findings.
  const lg = useMemo(() => legitInvisibles(text), [text]);
  const residual = lg.residual;
  const s = useMemo(() => scan(text, lg.legit), [text, lg]);
  const found = CLASSES.filter((c) => s.counts[c.id] > 0);
  const ctx = { bytes: analysis.bytes, name: base, analysis, text };
  const tabs = tabsFor('text', [
    { id: 'view', label: 'Hidden characters', render: () => <Visualised text={text} legit={lg.legit} /> },
    { id: 'decode', label: 'Decoders', render: () => <Decoders text={residual} /> },
    { id: 'detect', label: 'Detectors', render: () => <Detectors text={residual} /> },
    { id: 'more', label: 'More decoders', render: () => <TextDecodersCards text={residual} name={base} /> },
    { id: 'raw', label: 'Bytes', render: () => <RawBytesTools bytes={analysis.bytes} name={base} /> },
    ...libTabFor({ kind: 'text', bytes: analysis.bytes, text, name: base }),
  ], ctx);
  return (
    <div className="sa-workspace">
      <div className="sa-detect-line">
        <span>{plural([...text].length, 'character')}, {plural(text.split('\n').length, 'line')}</span>
        {found.length === 0 && s.trailing === 0 ? <Verdict level="clean">No invisible characters or trailing whitespace</Verdict> : null}
        {found.map((c) => <Verdict key={c.id} level="detected">{plural(s.counts[c.id], c.label.toLowerCase().replace(/s$/, ''), c.label.toLowerCase())}</Verdict>)}
        {s.trailing > 0 && <Verdict level="possible">{plural(s.trailing, 'trailing space / tab character')}</Verdict>}
        {lg.count > 0 && <span className="sa-muted" title={[...new Set(lg.reasons.values())].join(', ')}>{plural(lg.count, 'invisible character')} in normal emoji / spacing use ignored</span>}
      </div>
      <TabbedWorkspace tabs={tabs} ctx={ctx} />
    </div>
  );
}
