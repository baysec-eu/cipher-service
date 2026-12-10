/**
 * Image analysis workspace (Analyze mode, Image carrier).
 * Viewer on top (original vs result), tool tabs below:
 *   Planes - channel / bit-plane browser (arrow keys step through all 32 planes)
 *   Filters - colour filters, masks, enhancement, error level analysis, frequency view
 *   Combine - XOR / ADD / SUB / AND / OR / difference / blend with a second image
 *   LSB data - ordered extraction + brute force
 *   Detect - statistical tests
 *   Structure - raw file bytes: chunks, trailing data, PNG repair, metadata, carving, strings, entropy
 *   Histogram - per-channel value histograms
 */

import { useActiveKeydown } from './shared/index.js';
import React, { useEffect, useMemo, useState, useCallback } from 'react';
import { ChevronLeft, ChevronRight, Upload, Play, Grid } from 'lucide-react';
import StegoImageViewer from './StegoImageViewer.jsx';
import StegoLsbPanel from './StegoLsbPanel.jsx';
import StegoDetectPanel from './StegoDetectPanel.jsx';
import StegoStructurePanel, { decodeImageBytes } from './StegoStructurePanel.jsx';
import { planeFilterRGBA, planeBrowser, colorFilters, xorMask, andMask, combineRGBA } from '../lib/steganography/stegFilters.js';
import { imageEnhance, errorLevelAnalysis } from '../lib/steganography/stegFormats.js';
import { imageDFT, colorHistogram } from '../lib/steganography/steganalysis.js';
import { decodeImageCarrier } from '../lib/steganography/mediaOps.js';
import { useTool, ToolCard, Seg, Chart, checkOpResult, CopyButton, DownloadButton, downloadText, fmtInt, TabbedWorkspace, plural, useStegMobile } from './StegoShared.jsx';
import { tabsFor } from './StegoRegistry.js';
import { libTabFor } from './StegoReport.jsx';
import { PaletteTab, GifFramesTab } from './StegoPaletteTab.jsx';
import { useJpeg, JpegStructure, DctTab, DctExtract } from './StegoJpegPanels.jsx';
import { usePx, usePxImage, usePiet, BitFieldMatrix, SweepCard, KnownToolsCard, PixelStructureCards, PixelDetectCards, PietCard } from './StegoPixelPanels.jsx';

const CHANNELS = [
  { value: 'r', label: 'Red' }, { value: 'g', label: 'Green' }, { value: 'b', label: 'Blue' }, { value: 'a', label: 'Alpha' },
];
const CH_ORDER = ['r', 'g', 'b', 'a'];
const CH_NAME = { r: 'Red', g: 'Green', b: 'Blue', a: 'Alpha', all: 'Any of R/G/B' };

/** Turn an operation's image output (SIMG1 carrier or PNG data URL) into RGBA. */
async function opImage(out, label) {
  checkOpResult(out, label);
  const s = String(out).trim();
  if (s.startsWith('SIMG1:')) return decodeImageCarrier(s);
  if (s.startsWith('data:image')) {
    const b64 = s.slice(s.indexOf(',') + 1);
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return decodeImageBytes(bytes);
  }
  throw new Error(`Unexpected output from ${label}: ${s.slice(0, 120)}`);
}

// ---------------------------------------------------------------------------
/** Render the plane(s) chosen in the channel bar: one channel -> black / white,
 *  several channels -> each channel's bit in its own colour. */
function renderBarPlane(img, bar) {
  const chans = bar.order.split('').filter((c) => 'rgba'.includes(c));
  const uniq = [...new Set(chans)];
  if (uniq.length <= 1) return planeFilterRGBA(img, uniq[0] || 'r', bar.primary);
  const { data, width, height } = img;
  const out = new Uint8ClampedArray(width * height * 4);
  const off = { r: 0, g: 1, b: 2, a: 3 };
  for (let i = 0; i < width * height; i++) {
    const p = i * 4;
    for (const c of uniq) {
      const bit = (data[p + off[c]] >> bar.primary) & 1 ? 255 : 0;
      if (c === 'a') { out[p] = Math.max(out[p], bit >> 1); out[p + 1] = Math.max(out[p + 1], bit >> 1); out[p + 2] = Math.max(out[p + 2], bit >> 1); } else out[p + off[c]] = bit;
    }
    out[p + 3] = 255;
  }
  return out;
}

const barPlaneLabel = (bar) => {
  const u = [...new Set(bar.order.split(''))];
  const name = u.length === 1 ? CH_NAME[u[0]] : u.map((c) => c.toUpperCase()).join('');
  return `${name} plane ${bar.primary}${bar.primary === 0 ? ' (LSB)' : bar.primary === 7 ? ' (MSB)' : ''}`;
};

const ORDER_PRESETS = ['r', 'g', 'b', 'a', 'rgb', 'bgr', 'rgba', 'argb', 'bgra', 'abgr'];

/** Always-visible channel bar shared by the plane viewer and LSB extraction. */
function ChannelBar({ bar, setBar, onStep }) {
  const setBit = (b, add) => setBar((v) => {
    if (!add) return { ...v, bits: [b], primary: b };
    const bits = v.bits.includes(b) ? (v.bits.length > 1 ? v.bits.filter((x) => x !== b) : v.bits) : [...v.bits, b];
    return { ...v, bits, primary: bits.includes(b) ? b : bits[bits.length - 1] };
  });
  return (
    <div className="sa-chbar">
      <div className="sa-chbar-group">
        <span className="sa-flabel">Channel</span>
        <Seg small value={ORDER_PRESETS.includes(bar.order) ? bar.order : ''} onChange={(o) => setBar((v) => ({ ...v, order: o }))}
          options={ORDER_PRESETS.map((o) => ({ value: o, label: o.toUpperCase() }))} />
        <label className="sa-inline" title="Any channel order, e.g. gbr or rgba"><span className="sa-flabel">Custom</span>
        <input className="sa-input sm mono" aria-label="Custom channel order" value={bar.order}
          onChange={(e) => { const o = e.target.value.toLowerCase().replace(/[^rgba]/g, '').slice(0, 8); if (o) setBar((v) => ({ ...v, order: o })); }} /></label>
      </div>
      <div className="sa-chbar-group">
        <span className="sa-flabel" title="Click one bit, Shift+click to add more bits for extraction">Bit</span>
        <div className="sa-seg sm">
          {[7, 6, 5, 4, 3, 2, 1, 0].map((b) => (
            <button key={b} type="button" title="Shift+click adds the bit to the extraction set"
              className={`${bar.bits.includes(b) ? 'active' : ''} ${bar.primary === b ? 'primary' : ''}`}
              onClick={(e) => setBit(b, e.shiftKey)}>{b}</button>
          ))}
        </div>
        <button type="button" className="sa-btn sm" onClick={() => onStep(-1)} title="Previous plane (Arrow left)" aria-label="Previous bit plane"><ChevronLeft size={14} /></button>
        <button type="button" className="sa-btn sm" onClick={() => onStep(1)} title="Next plane (Arrow right)" aria-label="Next bit plane"><ChevronRight size={14} /></button>
      </div>
      <div className="sa-chbar-group">
        <Seg small value={bar.scan} onChange={(v) => setBar((x) => ({ ...x, scan: v }))} options={[{ value: 'xy', label: 'Rows' }, { value: 'yx', label: 'Columns' }]} />
        <Seg small value={bar.bitFirst} onChange={(v) => setBar((x) => ({ ...x, bitFirst: v }))} options={[{ value: 'msb', label: 'MSB first' }, { value: 'lsb', label: 'LSB first' }]} />
        {bar.bits.length > 1 && <Seg small value={bar.planeOrder} onChange={(v) => setBar((x) => ({ ...x, planeOrder: v }))} options={[{ value: 'low', label: 'Low bit first' }, { value: 'high', label: 'High bit first' }]} />}
      </div>
    </div>
  );
}

function PlanesTab({ carrier, show, bar }) {
  const tool = useTool();
  const single = [...new Set(bar.order.split(''))];
  const montage = () => tool.run(async () => {
    const ch = single.length === 1 ? single[0] : 'all';
    const img2 = await opImage(planeBrowser(carrier, ch, 'simg'), 'bit-plane montage');
    show(img2, `All 8 planes of ${CH_NAME[ch]} (bit 0 on the left)`);
  });
  return (
    <ToolCard title="Bit planes" tool={tool}
      desc="The channel bar above picks what is shown: one channel renders that bit in black and white, several channels show each channel's bit in its own color. Arrow left / right steps through all 32 planes (R0 ... A7), up / down changes the bit. Hidden data in low planes looks like noise, a block or text while natural content dominates the high planes."
      actions={<button type="button" className="sa-btn" onClick={montage} disabled={tool.busy}><Grid size={13} /> Montage of 8 planes</button>}>
      <p className="sa-muted">Showing {barPlaneLabel(bar)}. Arrow keys step through planes.</p>
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
const COLOR_FILTERS = [
  { value: 'invert', label: 'Invert' }, { value: 'grayscale', label: 'Grey' }, { value: 'gray-bits', label: 'Grey LSB' },
  { value: 'isolate-red', label: 'Red only' }, { value: 'isolate-green', label: 'Green only' }, { value: 'isolate-blue', label: 'Blue only' },
  { value: 'isolate-alpha', label: 'Alpha as grey' }, { value: 'random-colormap', label: 'Random color map' }, { value: 'threshold', label: 'Threshold' },
];

// Small 3x3 convolutions / point operations (applied to R, G, B).
const KERNELS = {
  sharpen: [0, -1, 0, -1, 5, -1, 0, -1, 0],
  edges: [-1, -1, -1, -1, 8, -1, -1, -1, -1],
  edgeEnhance: [-1, -1, -1, -1, 10, -1, -1, -1, -1].map((v) => v / 2),
  emboss: [-2, -1, 0, -1, 1, 1, 0, 1, 2],
};
function convolve(img, k, bias = 0) {
  const { data, width: w, height: h } = img;
  const out = new Uint8ClampedArray(data.length);
  for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
    const o = (y * w + x) * 4;
    for (let c = 0; c < 3; c++) {
      let s = 0;
      for (let ky = -1; ky <= 1; ky++) for (let kx = -1; kx <= 1; kx++) {
        const yy = Math.min(h - 1, Math.max(0, y + ky)), xx = Math.min(w - 1, Math.max(0, x + kx));
        s += data[(yy * w + xx) * 4 + c] * k[(ky + 1) * 3 + kx + 1];
      }
      out[o + c] = s + bias;
    }
    out[o + 3] = 255;
  }
  return { data: out, width: w, height: h };
}
function pointOp(img, fn) {
  const out = new Uint8ClampedArray(img.data.length);
  for (let i = 0; i < img.data.length; i += 4) { out[i] = fn(img.data[i]); out[i + 1] = fn(img.data[i + 1]); out[i + 2] = fn(img.data[i + 2]); out[i + 3] = 255; }
  return { data: out, width: img.width, height: img.height };
}

function FiltersTab({ carrier, img, show }) {
  const colorTool = useTool();
  const maskTool = useTool();
  const enhTool = useTool();
  const elaTool = useTool();
  const dftTool = useTool();
  const edgeTool = useTool();
  const [seed, setSeed] = useState(1);
  const [thr, setThr] = useState(128);
  const [mask, setMask] = useState('0x01');
  const [amount, setAmount] = useState(4);
  const [elaQ, setElaQ] = useState(75);
  const [elaS, setElaS] = useState(15);
  const [cmap, setCmap] = useState('grayscale');
  const [logScale, setLogScale] = useState(true);
  const [lastColor, setLastColor] = useState(null);

  const runColor = (f, s = seed, t = thr) => colorTool.run(async () => {
    setLastColor(f);
    const label = COLOR_FILTERS.find((x) => x.value === f)?.label || f;
    show(await opImage(colorFilters(carrier, f, s, t, 'simg'), 'color filter'), `${label}${f === 'random-colormap' ? ` (seed ${s})` : f === 'threshold' ? ` at ${t}` : ''}`);
  });

  return (
    <div className="sa-stack">
      <ToolCard title="Color filters" tool={colorTool}
        desc="Isolate a channel, invert, convert to grey, map luminance to random colors (makes near-identical values stand apart) or threshold. Random color map and threshold reveal faint text drawn with almost the same color as the background.">
        <div className="sa-btn-grid">
          {COLOR_FILTERS.map((f) => <button key={f.value} type="button" className={`sa-btn ${lastColor === f.value ? 'active' : ''}`} onClick={() => runColor(f.value)}>{f.label}</button>)}
        </div>
        <div className="sa-row sa-mt">
          <label className="sa-inline">Seed <input className="sa-input sm" type="number" value={seed} onChange={(e) => setSeed(e.target.value)} /></label>
          <button type="button" className="sa-btn sm" onClick={() => { const s = (parseInt(seed, 10) || 1) + 1; setSeed(s); runColor('random-colormap', s); }}>Next random map</button>
          <label className="sa-inline">Threshold <input type="range" min="0" max="255" value={thr} onChange={(e) => { setThr(e.target.value); if (lastColor === 'threshold') runColor('threshold', seed, e.target.value); }} /> {thr}</label>
        </div>
      </ToolCard>

      <ToolCard title="Edges and sharpening" tool={edgeTool}
        desc="3x3 convolutions: find edges, edge enhance, sharpen and emboss, plus solarize. Low-amplitude marks and seams from pasted regions stand out.">
        <div className="sa-btn-grid">
          {[['edges', 'Find edges'], ['edgeEnhance', 'Edge enhance'], ['sharpen', 'Sharpen'], ['emboss', 'Emboss']].map(([k, l]) => (
            <button key={k} type="button" className="sa-btn" onClick={() => edgeTool.run(async () => show(convolve(img, KERNELS[k], k === 'emboss' ? 128 : 0), l))}>{l}</button>
          ))}
          <button type="button" className="sa-btn" onClick={() => edgeTool.run(async () => show(pointOp(img, (v) => (v < 128 ? v : 255 - v)), 'Solarize'))}>Solarize</button>
        </div>
      </ToolCard>

      <ToolCard title="Byte masks" tool={maskTool}
        desc="XOR or AND every R, G, B byte with a constant. AND 0x01 keeps only the LSB (then dark = 0, nearly black = 1); XOR 0xFF inverts.">
        <div className="sa-row">
          <label className="sa-inline">Mask <input className="sa-input sm mono" value={mask} onChange={(e) => setMask(e.target.value)} /></label>
          <button type="button" className="sa-btn" onClick={() => maskTool.run(async () => show(await opImage(xorMask(carrier, mask, 'simg'), 'XOR mask'), `XOR ${mask}`))}>XOR</button>
          <button type="button" className="sa-btn" onClick={() => maskTool.run(async () => show(await opImage(andMask(carrier, mask, 'simg'), 'AND mask'), `AND ${mask}`))}>AND</button>
        </div>
      </ToolCard>

      <ToolCard title="Enhancement" tool={enhTool}
        desc="High-pass residual (removes the picture, keeps fine noise and edges), histogram equalisation, contrast stretch and gamma. Useful to bring out low-contrast hidden marks.">
        <div className="sa-row">
          {[['highpass', 'High-pass'], ['histeq', 'Equalise'], ['contrast', 'Contrast stretch'], ['gamma', 'Gamma']].map(([v, l]) => (
            <button key={v} type="button" className="sa-btn" onClick={() => enhTool.run(async () => show(await opImage(imageEnhance(carrier, v, amount), 'enhancement'), `${l}${v === 'highpass' || v === 'gamma' ? ` x${amount}` : ''}`))}>{l}</button>
          ))}
          <label className="sa-inline">Amount <input className="sa-input sm" type="number" min="0.1" step="0.5" value={amount} onChange={(e) => setAmount(e.target.value)} /></label>
        </div>
      </ToolCard>

      <ToolCard title="Error level analysis" tool={elaTool}
        desc="Re-quantises every 8x8 block with a JPEG table at the chosen quality and amplifies the difference. Regions edited or pasted after the last save show a different error level. This is a block-DCT approximation of re-saving as JPEG, so read it comparatively, not absolutely.">
        <div className="sa-row">
          <label className="sa-inline">Quality <input className="sa-input sm" type="number" min="1" max="100" value={elaQ} onChange={(e) => setElaQ(e.target.value)} /></label>
          <label className="sa-inline">Scale <input className="sa-input sm" type="number" min="1" max="100" value={elaS} onChange={(e) => setElaS(e.target.value)} /></label>
          <button type="button" className="sa-btn primary" onClick={() => elaTool.run(async (p) => { p(0, 1, 'Re-quantising 8x8 blocks'); show(await opImage(errorLevelAnalysis(carrier, elaQ, elaS), 'error level analysis'), `Error level q${elaQ} x${elaS}`); })}><Play size={13} /> Run</button>
        </div>
      </ToolCard>

      <ToolCard title="Frequency view (2D Fourier transform)" tool={dftTool}
        desc="Log-magnitude spectrum, centred. Periodic patterns, watermarks and some frequency-domain embedding appear as off-centre peaks or lines. The image is downscaled to at most 256 px per side first.">
        <div className="sa-row">
          <Seg small value={cmap} onChange={setCmap} options={[{ value: 'grayscale', label: 'Grey' }, { value: 'viridis', label: 'Viridis' }]} />
          <label className="sa-inline"><input type="checkbox" checked={logScale} onChange={(e) => setLogScale(e.target.checked)} /> Log scale</label>
          <button type="button" className="sa-btn primary" onClick={() => dftTool.run(async (p) => { p(0, 1, 'Computing 2D FFT'); show(await opImage(imageDFT(carrier, cmap, logScale, 'carrier'), 'frequency view'), 'Frequency spectrum'); })}><Play size={13} /> Run</button>
        </div>
      </ToolCard>
    </div>
  );
}

// ---------------------------------------------------------------------------
function CombineTab({ img, show }) {
  const tool = useTool();
  const [other, setOther] = useState(null);
  const [op, setOp] = useState('xor');
  const [alpha, setAlpha] = useState(0.5);
  const inputRef = React.useRef(null);

  const load = (file) => tool.run(async () => {
    if (!file) return;
    const decoded = await decodeImageBytes(new Uint8Array(await file.arrayBuffer()), file.type || 'image/png');
    setOther({ img: decoded, name: file.name });
  });

  const run = (o = op, a = alpha) => tool.run(async () => {
    if (!other) throw new Error('Load a second image first.');
    const out = combineRGBA(img, other.img, o, a);
    show(out, `${o.toUpperCase()}${o === 'blend' ? ` ${Math.round(a * 100)}%` : ''} with ${other.name}`);
  });

  return (
    <ToolCard title="Combine with a second image" tool={tool}
      desc="Pixelwise XOR / ADD / SUB / AND / OR / absolute difference / blend of the original and another image. XOR or difference of two near-identical images exposes exactly the pixels that were changed; blend helps line up overlays. Results cover the overlapping area.">
      <input ref={inputRef} type="file" accept="image/*" style={{ display: 'none' }} onChange={(e) => { load(e.target.files[0]); e.target.value = ''; }} />
      <div className="sa-row">
        <button type="button" className="sa-btn" onClick={() => inputRef.current?.click()}><Upload size={13} /> {other ? 'Replace' : 'Open second image'}</button>
        {other && <span className="sa-muted">{other.name} - {other.img.width} x {other.img.height}px{(other.img.width !== img.width || other.img.height !== img.height) ? ' (size differs, overlap used)' : ''}</span>}
      </div>
      <div className="sa-row sa-mt">
        <Seg value={op} onChange={(o) => { setOp(o); if (other) run(o); }} options={['xor', 'add', 'sub', 'and', 'or', 'diff', 'blend'].map((o) => ({ value: o, label: o === 'diff' ? 'Difference' : o.toUpperCase() }))} />
        {op === 'blend' && <label className="sa-inline">Second image weight <input type="range" min="0" max="1" step="0.05" value={alpha} onChange={(e) => { const a = parseFloat(e.target.value); setAlpha(a); if (other) run('blend', a); }} /> {Math.round(alpha * 100)}%</label>}
        <button type="button" className="sa-btn primary" onClick={() => run()} disabled={!other || tool.busy}><Play size={13} /> Combine</button>
      </div>
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
function HistogramTab({ carrier, name }) {
  const tool = useTool();
  const [hist, setHist] = useState(null);
  const [log, setLog] = useState(false);
  const [csv, setCsv] = useState('');

  const run = () => tool.run(async () => {
    const out = checkOpResult(colorHistogram(carrier, 'csv'), 'histogram');
    const R = [], G = [], B = [], A = [];
    for (const line of out.split('\n')) {
      const m = /^(\d+),(\d+),(\d+),(\d+),(\d+)$/.exec(line.trim());
      if (m) { R.push(+m[2]); G.push(+m[3]); B.push(+m[4]); A.push(+m[5]); }
    }
    if (R.length !== 256) throw new Error('Histogram output could not be read.');
    setHist({ R, G, B, A });
    setCsv(out);
  });
  useEffect(() => { run(); }, [carrier]); // eslint-disable-line react-hooks/exhaustive-deps

  const pairBalance = (h) => {
    let diff = 0, tot = 0;
    for (let k = 0; k < 128; k++) { diff += Math.abs(h[2 * k] - h[2 * k + 1]); tot += h[2 * k] + h[2 * k + 1]; }
    return tot ? diff / tot : 0;
  };
  const chans = hist ? [['Red', hist.R, '#e05a5a'], ['Green', hist.G, '#4fbf6a'], ['Blue', hist.B, '#5a7fe0'], ['Alpha', hist.A, '#b3b3b3']] : [];
  return (
    <ToolCard title="Histogram per channel" tool={tool}
      desc="Count of each value 0-255. LSB replacement evens out neighbouring pairs (2k, 2k+1), giving a comb-free, staircase look; the pair imbalance figure drops toward 0. Palette or synthetic images can look odd without hidden data."
      actions={(
        <>
          <label className="sa-inline"><input type="checkbox" checked={log} onChange={(e) => setLog(e.target.checked)} /> Log scale</label>
          {csv && <><CopyButton small text={csv} label="Copy CSV" /><DownloadButton small onClick={() => downloadText(csv, `${name}_histogram.csv`)} label="CSV" /></>}
        </>
      )}>
      <div className="sa-hist-grid">
        {chans.map(([label, values, color]) => (
          <div key={label} className="sa-hist">
            <div className="sa-hist-head"><strong style={{ color }}>{label}</strong><span className="sa-muted">pair imbalance {pairBalance(values).toFixed(4)}</span></div>
            <Chart kind="bars" height={110} log={log} series={[{ values, color, label }]} xLabel={(i) => `value ${i} (0x${i.toString(16).padStart(2, '0')}, LSB ${i & 1})`} />
          </div>
        ))}
      </div>
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
const PLANE_SEQ = CH_ORDER.flatMap((c) => [0, 1, 2, 3, 4, 5, 6, 7].map((b) => [c, b]));

export default function StegoAnalysisImage({ img, carrier, fileBytes, fileName, analysis }) {
  const [result, setResult] = useState(null);
  const [bar, setBar] = useState({ order: 'r', bits: [0], primary: 0, scan: 'xy', bitFirst: 'msb', planeOrder: 'low' });
  const base = useMemo(() => (fileName || 'image').replace(/\.[^.]+$/, ''), [fileName]);
  const show = useCallback((im, label) => setResult({ img: im, label }), []);

  // Channel bar drives the plane view (also on load: red plane 0 appears immediately).
  useEffect(() => { show({ data: renderBarPlane(img, bar), width: img.width, height: img.height }, barPlaneLabel(bar)); }, [img, bar.order, bar.primary]); // eslint-disable-line react-hooks/exhaustive-deps

  const step = useCallback((d) => setBar((v) => {
    const u = [...new Set(v.order.split(''))];
    const ch = u.length === 1 ? u[0] : 'r';
    const idx = PLANE_SEQ.findIndex(([c, b]) => c === ch && b === v.primary);
    const [c, b] = PLANE_SEQ[(idx + d + PLANE_SEQ.length) % PLANE_SEQ.length];
    return { ...v, order: c, bits: [b], primary: b };
  }), []);

  // Arrow keys step through planes - only while this view is visible (views stay mounted when hidden).
  useActiveKeydown((e) => {
      if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
      // Plane stepping only when nothing else owns the arrow keys (page, viewer or channel bar focused).
      const t = e.target;
      if (t && t !== document.body && !(t.closest && t.closest('.sa-viewer, .sa-chbar'))) return;
      if (e.key === 'ArrowRight') { step(1); e.preventDefault(); }
      else if (e.key === 'ArrowLeft') { step(-1); e.preventDefault(); }
      else if (e.key === 'ArrowUp') { setBar((v) => { const b = Math.min(7, v.primary + 1); return { ...v, bits: [b], primary: b }; }); e.preventDefault(); }
      else if (e.key === 'ArrowDown') { setBar((v) => { const b = Math.max(0, v.primary - 1); return { ...v, bits: [b], primary: b }; }); e.preventDefault(); }
  });

  const px = usePx();
  const pimg = usePxImage(px, fileBytes);
  const piet = usePiet(px, pimg);
  const [preset, setPreset] = useState(null);
  const isJpeg = /JPEG/.test(analysis?.format || '');
  const jp = useJpeg();
  const ctx = { img, carrier, bytes: fileBytes, name: base, show, bar, setBar, analysis, px, pimg };
  // Phone: the channel bar lives in a full-screen sheet opened from the bottom bar or the summary line.
  const mob = useStegMobile();
  const { setSecondary } = mob;
  useEffect(() => { setSecondary({ label: 'Channels', sheet: 'channels' }); return () => setSecondary(null); }, [setSecondary]);
  const barSummary = `${bar.order.toUpperCase()} - bit ${[...bar.bits].sort((a, b) => b - a).join('+')} - ${bar.scan === 'xy' ? 'rows' : 'columns'} - ${bar.bitFirst === 'msb' ? 'MSB first' : 'LSB first'}${bar.bits.length > 1 ? ` - ${bar.planeOrder === 'low' ? 'low bit first' : 'high bit first'}` : ''}`;
  const tabs = tabsFor('image', [
    { id: 'planes', label: 'Bit planes', render: (c) => <PlanesTab carrier={carrier} show={show} bar={c.bar} /> },
    ...(piet && piet.likelyPiet ? [{ id: 'piet', label: 'Piet', render: () => <PietCard px={px} img={pimg} analysis={piet} /> }] : []),
    { id: 'lsb', label: 'LSB data', render: (c) => (
      <>
        <StegoLsbPanel img={img} name={base} bar={c.bar} setBar={setBar} hideSweep={!!pimg} />
        {pimg && <BitFieldMatrix px={px} img={pimg} bar={c.bar} name={base} preset={preset} />}
        {pimg && <SweepCard px={px} img={pimg} name={base} onLoad={setPreset} />}
        {pimg && <KnownToolsCard px={px} img={pimg} bytes={fileBytes} name={base} />}
      </>
    ) },
    { id: 'detect', label: 'Detect', render: () => (
      <>
        <StegoDetectPanel img={img} name={base} onShowImage={show} />
        {pimg && <PixelDetectCards px={px} img={pimg} show={show} />}
      </>
    ) },
    { id: 'structure', label: 'Structure', render: () => (fileBytes ? (
      <>
        {isJpeg && jp && <JpegStructure jp={jp} bytes={fileBytes} name={base} />}
        <PixelStructureCards px={px} img={pimg} bytes={fileBytes} name={base} show={show} />
        <StegoStructurePanel bytes={fileBytes} name={base} onShowImage={show} hideIhdr={!!pimg && pimg.format === 'png'} />
      </>
    ) : <p className="sa-muted">Original file bytes are not available.</p>) },
    ...(isJpeg && jp && fileBytes ? [
      { id: 'dct', label: 'DCT', render: () => <DctTab jp={jp} bytes={fileBytes} /> },
      { id: 'dctx', label: 'Extract from DCT', render: () => <DctExtract jp={jp} bytes={fileBytes} name={base} /> },
    ] : []),
    { id: 'frames', label: 'Frames', applies: () => /GIF/.test(analysis?.format || ''), render: () => <GifFramesTab bytes={fileBytes} show={show} /> },
    { id: 'palette', label: 'Palette', applies: () => /GIF/.test(analysis?.format || '') || (/PNG/.test(analysis?.format || '') && fileBytes && fileBytes[25] === 3), render: () => <PaletteTab bytes={fileBytes} format={analysis?.format || ''} show={show} /> },
    { id: 'filters', label: 'Filters', render: () => <FiltersTab carrier={carrier} img={img} show={show} /> },
    { id: 'combine', label: 'Combine', render: () => <CombineTab img={img} show={show} /> },
    { id: 'histogram', label: 'Histogram', render: () => <HistogramTab carrier={carrier} name={base} /> },
    ...libTabFor({ kind: 'image', img, bytes: fileBytes, name: base, format: analysis?.format }),
  ], ctx);

  return (
    <div className="sa-workspace">
      <StegoImageViewer left={img} right={result?.img} leftLabel="Original" rightLabel={result?.label || 'Result'} name={base} />
      {analysis?.lenientNote && <div className="sa-note">{analysis.lenientNote}{/PNG|JPEG/.test(analysis.format || '') ? ' Check Structure for the repair.' : ''}</div>}
      <button type="button" className="pio-phone-only sa-chsum" onClick={() => mob.setSheet('channels')}><span className="sa-flabel">Channels</span> {barSummary}</button>
      <div className="steg-msheet" data-msheet={mob.sheet === 'channels' ? 'open' : undefined}>
        <div className="mobile-sheet-head"><span>Channels</span><button type="button" className="sa-btn" onClick={() => mob.setSheet(null)}>Close</button></div>
        <ChannelBar bar={bar} setBar={setBar} onStep={step} />
      </div>
      <TabbedWorkspace tabs={tabs} ctx={ctx} info={`${analysis?.format || 'Image'} - ${img.width} x ${img.height}px - ${plural(fileBytes?.length || 0, 'byte')}`} />
    </div>
  );
}
