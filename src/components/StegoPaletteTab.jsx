/**
 * Palette viewer (GIF / indexed PNG) and GIF frame browser for the image
 * workspace. Palette tricks - two indexes with the same colour, data in the
 * index LSBs, unused entries - become visible with per-index highlight,
 * random colour remapping and the index LSB plane.
 */

import React, { useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, Shuffle } from 'lucide-react';
import { decodeGif, decodeIndexedPng, paletteUsage } from '../lib/stegformats/index.js';
import { ToolCard, DataTable, Seg, Verdict, CopyButton, fmtInt, hex2 } from './StegoShared.jsx';

function indicesToImage(width, height, indices, palette, map) {
  const out = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const ix = indices[i];
    const c = map ? map(ix) : [palette[ix * 3], palette[ix * 3 + 1], palette[ix * 3 + 2]];
    out[i * 4] = c[0]; out[i * 4 + 1] = c[1]; out[i * 4 + 2] = c[2]; out[i * 4 + 3] = 255;
  }
  return { data: out, width, height };
}

/** Decode the palette source of the file: indexed PNG, or GIF frame N. */
export function usePaletteSource(bytes, format) {
  return useMemo(() => {
    try {
      if (/GIF/.test(format)) { const g = decodeGif(bytes); return { gif: g }; }
      if (/PNG/.test(format)) return { png: decodeIndexedPng(bytes) };
    } catch (e) { return { error: e.message }; }
    return { error: 'no palette' };
  }, [bytes, format]);
}

export function PaletteTab({ bytes, format, show }) {
  const src = usePaletteSource(bytes, format);
  const [frame, setFrame] = useState(0);
  const [sel, setSel] = useState(null);
  const [seed, setSeed] = useState(1);
  const layer = src.gif ? src.gif.frames[Math.min(frame, src.gif.frames.length - 1)] : src.png;
  const palette = layer ? layer.palette : null;
  const W = src.gif ? layer?.w : src.png?.width;
  const H = src.gif ? layer?.h : src.png?.height;
  const usage = useMemo(() => (layer ? paletteUsage(layer.indices, 256) : null), [layer]);
  const n = palette ? palette.length / 3 : 0;
  const dupes = useMemo(() => {
    if (!palette) return new Set();
    const seen = new Map(); const d = new Set();
    for (let i = 0; i < n; i++) { const k = `${palette[i * 3]},${palette[i * 3 + 1]},${palette[i * 3 + 2]}`; if (seen.has(k) && usage[i] && usage[seen.get(k)]) { d.add(i); d.add(seen.get(k)); } else if (!seen.has(k)) seen.set(k, i); }
    return d;
  }, [palette, usage, n]);

  if (src.error || !layer) return <p className="sa-muted">No palette available: {src.error}.</p>;
  const view = (label, map) => show(indicesToImage(W, H, layer.indices, palette, map), label);
  const rows = Array.from({ length: n }, (_, i) => ({ i, r: palette[i * 3], g: palette[i * 3 + 1], b: palette[i * 3 + 2], used: usage[i] }));
  const randomMap = (s) => { let x = s >>> 0 || 1; const rnd = () => { x = (x * 1664525 + 1013904223) >>> 0; return x & 255; }; const t = Array.from({ length: 256 }, () => [rnd(), rnd(), rnd()]); return (ix) => t[ix]; };
  const order = rows.map((r) => `${r.i}\t#${hex2(r.r)}${hex2(r.g)}${hex2(r.b)}\t${r.used}`).join('\n');

  return (
    <ToolCard title={`Palette - ${n} entries${src.gif ? ` (frame ${frame + 1}, ${layer.local ? 'local' : 'global'} table)` : ''}`}
      desc="Click an index to show only the pixels that use it. Random colors give every index its own color, which reveals entries that share a color (a classic way to draw invisible text). The index LSB plane shows bit 0 of every palette index. Entries that share a color and are both used are marked."
      actions={(
        <>
          {src.gif && src.gif.frames.length > 1 && <Seg small value={frame} onChange={(f) => { setFrame(f); setSel(null); }} options={src.gif.frames.map((_, i) => ({ value: i, label: `Frame ${i + 1}` }))} />}
          <button type="button" className="sa-btn" onClick={() => { const s = seed + 1; setSeed(s); view(`Random palette colors (seed ${s})`, randomMap(s)); }}><Shuffle size={13} /> Random colours</button>
          <button type="button" className="sa-btn" onClick={() => view('Palette index LSB plane', (ix) => (ix & 1 ? [255, 255, 255] : [0, 0, 0]))}>Index LSB plane</button>
          <button type="button" className="sa-btn" onClick={() => view('Palette applied')}>Normal</button>
          <CopyButton small text={order} label="Copy palette" />
        </>
      )}>
      <div className="sa-detect-line">
        <span>{fmtInt(rows.filter((r) => r.used).length)} of {n} entries used</span>
        {dupes.size > 0 ? <Verdict level="detected">{dupes.size} used entries share a color with another used entry</Verdict> : <Verdict level="clean">No duplicate used colors</Verdict>}
      </div>
      <div className="sa-palette">
        {rows.map((r) => (
          <button key={r.i} type="button" title={`index ${r.i}: #${hex2(r.r)}${hex2(r.g)}${hex2(r.b)}, ${r.used} pixels`}
            className={`sa-swatch ${sel === r.i ? 'active' : ''} ${dupes.has(r.i) ? 'dupe' : ''} ${r.used ? '' : 'unused'}`}
            style={{ background: `rgb(${r.r},${r.g},${r.b})` }}
            onClick={() => { setSel(r.i); view(`Pixels using palette index ${r.i}`, (ix) => (ix === r.i ? [255, 255, 255] : [24, 24, 28])); }}>
            <span>{r.i}</span>
          </button>
        ))}
      </div>
      <DataTable maxHeight={220} rowClass={(r) => (dupes.has(r.i) ? 'warn' : '')}
        columns={[
          { key: 'i', label: 'Index', mono: true },
          { key: 'c', label: 'Color', mono: true, render: (r) => <span><span className="sa-px-swatch" style={{ display: 'inline-block', background: `rgb(${r.r},${r.g},${r.b})`, marginRight: 6, verticalAlign: 'middle' }} />#{hex2(r.r)}{hex2(r.g)}{hex2(r.b)}</span> },
          { key: 'used', label: 'Pixels', mono: true, align: 'right', render: (r) => fmtInt(r.used) },
        ]}
        rows={rows.filter((r) => r.used || dupes.has(r.i))} />
    </ToolCard>
  );
}

export function GifFramesTab({ bytes, show }) {
  const g = useMemo(() => { try { return decodeGif(bytes); } catch (e) { return { error: e.message }; } }, [bytes]);
  const [i, setI] = useState(0);
  const [mode, setMode] = useState('composite');
  const f = g.frames ? g.frames[i] : null;
  useEffect(() => {
    if (!f) return;
    if (mode === 'composite') show({ data: f.rgba, width: g.width, height: g.height }, `Frame ${i + 1} of ${g.frames.length} (composited)`);
    else show(indicesToImage(f.w, f.h, f.indices, f.palette || new Uint8Array(768), (ix) => (ix === f.transparent ? [255, 0, 255] : [f.palette[ix * 3], f.palette[ix * 3 + 1], f.palette[ix * 3 + 2]])), `Frame ${i + 1} raw ${f.w} x ${f.h} at ${f.x},${f.y}`);
  }, [i, mode, f]); // eslint-disable-line react-hooks/exhaustive-deps
  if (g.error) return <p className="sa-muted">{g.error}</p>;
  return (
    <ToolCard title={`GIF frames - ${g.frames.length}`}
      desc="Steps through every frame. Composited shows what a viewer displays at that moment; raw shows only the frame's own rectangle and palette (transparent pixels in magenta). Frames with a tiny delay, a different palette or an off-canvas rectangle are where messages are usually hidden."
      actions={(
        <>
          <Seg small value={mode} onChange={setMode} options={[{ value: 'composite', label: 'Composited' }, { value: 'raw', label: 'Raw frame' }]} />
          <button type="button" className="sa-btn sm" onClick={() => setI((v) => Math.max(0, v - 1))}><ChevronLeft size={14} /></button>
          <span className="sa-mono">{i + 1} / {g.frames.length}</span>
          <button type="button" className="sa-btn sm" onClick={() => setI((v) => Math.min(g.frames.length - 1, v + 1))}><ChevronRight size={14} /></button>
        </>
      )}>
      <DataTable maxHeight={240} onRowClick={(r) => setI(r.n - 1)} rowClass={(r) => (r.n - 1 === i ? 'selected' : (r.delay > 0 && r.delay < 30) ? 'warn' : '')}
        columns={[
          { key: 'n', label: '#', mono: true },
          { key: 'rect', label: 'Rectangle', mono: true },
          { key: 'delay', label: 'Delay ms', mono: true, align: 'right' },
          { key: 'disposal', label: 'Disposal', mono: true },
          { key: 'pal', label: 'Palette' },
          { key: 'tr', label: 'Transparent', mono: true },
        ]}
        rows={g.frames.map((x, k) => ({ n: k + 1, rect: `${x.w} x ${x.h} at ${x.x},${x.y}`, delay: x.delay, disposal: x.disposal, pal: x.local ? 'local' : 'global', tr: x.transparent >= 0 ? x.transparent : '-' }))} />
      {g.comments.length > 0 && <p className="sa-vline">Comments: {g.comments.map((c, k) => <span key={k} className="sa-tag">{c}</span>)}</p>}
    </ToolCard>
  );
}
