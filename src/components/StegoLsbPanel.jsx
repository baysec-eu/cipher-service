/**
 * LSB data extraction for images: configurable channel order, bit planes,
 * bit order and scan order, full-length output with magic detection, plus a
 * brute-force sweep over every common combination.
 */

import React, { useState, useMemo } from 'react';
import { Play, Search } from 'lucide-react';
import { lsbExtractBytes } from '../lib/steganography/stegFilters.js';
import {
  useTool, yieldUI, ToolCard, BytesResult, DataTable, Seg, CopyButton, DownloadButton,
  detectMagic, detectLengthPrefix, printableRatio, printablePreview, downloadText, fmtInt, plural } from './StegoShared.jsx';

const CH = { r: 0, g: 1, b: 2, a: 3 };
const ORDER_PRESETS = ['rgb', 'bgr', 'r', 'g', 'b', 'a', 'rgba', 'argb', 'bgra', 'abgr'];

export function settingsLabel(s) {
  const planes = s.planes.map((p) => `b${p}`).join('+');
  return `${planes} ${s.order.toUpperCase()} ${s.bitFirst === 'msb' ? 'MSB-first' : 'LSB-first'} ${s.scan === 'xy' ? 'rows' : 'columns'}`;
}

function longestRun(bytes) {
  let best = 0, bestAt = 0, cur = 0, start = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127)) { if (cur === 0) start = i; cur++; if (cur > best) { best = cur; bestAt = start; } } else cur = 0;
  }
  return { len: best, at: bestAt };
}

/** Classify an extracted prefix: known signature, length-framed payload, or readable text. */
export function classifyStream(bytes, minRun, capacityBytes) {
  const magic = detectMagic(bytes);
  if (magic && !magic.weak) return { kind: 'file', label: `Signature: ${magic.name}`, preview: printablePreview(bytes.subarray(0, 48)), score: 100 };
  const framed = detectLengthPrefix(bytes, capacityBytes);
  if (framed) {
    const head = framed.payload.subarray(0, 96);
    return { kind: 'framed', label: `Length-prefixed ${framed.magic ? framed.magic.name : 'text'} (${plural(framed.length, 'byte')})`, preview: printablePreview(head), score: 90 };
  }
  const startRatio = printableRatio(bytes, 64);
  const run = longestRun(bytes);
  if (startRatio > 0.95 && run.len >= minRun) return { kind: 'text', label: 'Readable text from the start', preview: printablePreview(bytes.subarray(0, 96)), score: 70 + Math.min(20, run.len / 10) };
  if (run.len >= Math.max(minRun * 2, 16)) return { kind: 'text', label: `Printable run of ${run.len} at byte ${run.at}`, preview: printablePreview(bytes.subarray(run.at, run.at + 96)), score: 40 + Math.min(20, run.len / 10) };
  return null;
}

export default function StegoLsbPanel({ img, name, bar, setBar, hideSweep = false }) {
  const [result, setResult] = useState(null);
  const extractTool = useTool();
  const [minRun, setMinRun] = useState(8);
  const [hits, setHits] = useState(null);
  const bruteTool = useTool();

  const channelIdx = (o) => o.split('').filter((c) => CH[c] !== undefined).map((c) => CH[c]);
  const orderedPlanes = useMemo(() => {
    const p = [...bar.bits].sort((a, b) => a - b);
    return bar.planeOrder === 'high' ? p.reverse() : p;
  }, [bar.bits, bar.planeOrder]);
  const chIdx = channelIdx(bar.order);
  const capacityBytes = Math.floor((img.width * img.height * Math.max(1, chIdx.length) * Math.max(1, bar.bits.length)) / 8);

  const extract = (s) => extractTool.run(async (progress) => {
    const ch = channelIdx(s.order);
    if (!ch.length) throw new Error('Channel order must contain at least one of r, g, b, a.');
    if (!s.planes.length) throw new Error('Select at least one bit plane.');
    progress(0, 1, 'Extracting bits');
    await yieldUI();
    const bytes = lsbExtractBytes(img.data, img.width, img.height, { planes: s.planes, channels: ch, bitFirst: s.bitFirst, scan: s.scan });
    setResult({ bytes, settings: s, capacity: Math.floor((img.width * img.height * ch.length * s.planes.length) / 8) });
  });

  const current = () => ({ order: bar.order, planes: orderedPlanes, bitFirst: bar.bitFirst, scan: bar.scan });

  const loadSettings = (st) => {
    setBar((v) => ({ ...v, order: st.order, bits: [...st.planes], primary: st.planes[0], bitFirst: st.bitFirst, scan: st.scan,
      planeOrder: st.planes.length > 1 && st.planes[0] > st.planes[st.planes.length - 1] ? 'high' : 'low' }));
    extract(st);
  };

  const brute = () => bruteTool.run(async (progress) => {
    const hasAlpha = (() => { for (let i = 3; i < img.data.length; i += 4 * 97) if (img.data[i] !== 255) return true; return false; })();
    const orders = ['r', 'g', 'b', 'rgb', 'bgr', ...(hasAlpha ? ['a', 'rgba', 'abgr'] : [])];
    const planeSets = [[0], [1], [2], [3], [4], [5], [6], [7], [0, 1], [1, 0], [0, 1, 2], [0, 1, 2, 3]];
    const combos = [];
    for (const ps of planeSets) for (const o of orders) for (const bf of ['msb', 'lsb']) for (const sc of ['xy', 'yx']) combos.push({ planes: ps, order: o, bitFirst: bf, scan: sc });
    const found = [];
    const PREFIX = 16384;
    for (let i = 0; i < combos.length; i++) {
      const s = combos[i];
      const ch = channelIdx(s.order);
      const cap = Math.floor((img.width * img.height * ch.length * s.planes.length) / 8);
      const bytes = lsbExtractBytes(img.data, img.width, img.height, { planes: s.planes, channels: ch, bitFirst: s.bitFirst, scan: s.scan, maxBytes: PREFIX });
      const c = classifyStream(bytes, minRun, cap);
      if (c) found.push({ ...c, settings: s, label2: settingsLabel(s) });
      if (i % 4 === 3 || i === combos.length - 1) { progress(i + 1, combos.length, `Testing ${i + 1} of ${combos.length} combinations`); await yieldUI(); }
    }
    found.sort((a, b) => b.score - a.score);
    setHits({ found, total: combos.length });
  });

  const hitsText = hits ? hits.found.map((h) => `${h.label2}\t${h.label}\t${h.preview}`).join('\n') : '';

  return (
    <div className="sa-stack">
      <ToolCard title="LSB data extraction" tool={extractTool}
        desc="Reads the bits chosen in the channel bar from every pixel, in the chosen channel and scan order, and packs them into bytes. Bit 0 of RGB, MSB first, rows matches the plain LSB technique of Embed mode, whose stream begins with a 32-bit length."
        actions={(
          <>
            <button type="button" className="sa-btn" onClick={() => loadSettings({ order: 'rgb', planes: [0], bitFirst: 'msb', scan: 'xy' })}>Use Embed-mode layout</button>
            <button type="button" className="sa-btn primary" onClick={() => extract(current())} disabled={extractTool.busy}><Play size={13} /> Extract</button>
          </>
        )}>
        <p className="sa-muted">Settings from the channel bar: <strong className="sa-mono">{settingsLabel(current())}</strong> (Shift+click bits to read several per channel).</p>
        <p className="sa-muted sa-small">Stream size at these settings: {plural(capacityBytes, 'byte')}.</p>
        {result && (
          <>
            <h5 className="sa-h5">Extracted with {settingsLabel(result.settings)}</h5>
            <BytesResult bytes={result.bytes} name={`${name}_lsb`} capacityBytes={result.capacity} />
          </>
        )}
      </ToolCard>

      {!hideSweep && <ToolCard title="Brute-force LSB extraction" tool={bruteTool}
        desc="Tries every combination of bit plane(s), channel order, bit order and scan direction and lists those whose stream starts with a known file signature, a plausible length header followed by text, or readable text. Click a row to extract it in full."
        actions={(
          <>
            <label className="sa-inline">Min text run <input className="sa-input sm" type="number" min="4" max="64" value={minRun} onChange={(e) => setMinRun(parseInt(e.target.value, 10) || 8)} /></label>
            <button type="button" className="sa-btn primary" onClick={brute} disabled={bruteTool.busy}><Search size={13} /> Run brute force</button>
          </>
        )}>
        {hits && (
          <>
            <div className="sa-detect-line">
              <span>{fmtInt(hits.found.length)} of {fmtInt(hits.total)} combinations look meaningful (first 16 KB of each stream checked)</span>
              <span className="sa-gap" />
              {hits.found.length > 0 && <><CopyButton small text={hitsText} /><DownloadButton small onClick={() => downloadText(hitsText, `${name}_lsb_bruteforce.txt`)} /></>}
            </div>
            <DataTable maxHeight={300} onRowClick={(r) => loadSettings(r.settings)}
              rowClass={(r) => (result && settingsLabel(result.settings) === r.label2 ? 'selected' : '')}
              columns={[
                { key: 'label2', label: 'Settings', mono: true },
                { key: 'label', label: 'Finding', render: (r) => <span className={`sa-status ${r.kind === 'text' ? 'unknown' : 'bad-crc'}`}>{r.label}</span> },
                { key: 'preview', label: 'Preview', mono: true, render: (r) => <span className="sa-preview">{r.preview}</span> },
              ]}
              rows={hits.found} empty="Nothing readable found in any combination." />
          </>
        )}
      </ToolCard>}
    </div>
  );
}
