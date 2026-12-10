/**
 * Audio analysis workspace (Analyze mode, Audio carrier).
 * Any browser-decodable audio (WAV of any depth, MP3, Ogg, Opus, FLAC, M4A,
 * WebM, AIFF, video soundtracks). An always-visible source bar (Left / Right /
 * Mid / Side / each channel) drives every tool:
 *   Spectrogram (first, renders on load) - window, overlap, linear / log / mel
 *                 frequency scale, colour map, dB range, cursor readout, Shift+drag zoom
 *   Waveform, DTMF / Morse, LSB (lossless PCM only), Structure (container
 *   parsers for WAV / MP3 / Ogg / FLAC / MP4 / WebM / AIFF + hidden-data tools)
 */

import React, { useEffect, useMemo, useRef, useState, useCallback } from 'react';
import { Play } from 'lucide-react';
import StegoImageViewer from './StegoImageViewer.jsx';
import { ContainerStructure, RawBytesTools, MediaStructurePanel } from './StegoStructurePanel.jsx';
import { tabsFor } from './StegoRegistry.js';
import { libTabFor } from './StegoReport.jsx';
import { useAu, SignalsTab, SstvTab, LsbScanCard, TransformTab, WorkingBanner, Mp3BitsCard } from './StegoAudioPanels.jsx';
import { encodeAudioCarrier } from '../lib/steganography/mediaOps.js';
import { fftRadix2, lsbChiData, audioLSBChi } from '../lib/steganography/steganalysis.js';
import { dtmfDecode, morseAudioDecode } from '../lib/steganography/stegFormats.js';
import {
  useTool, yieldUI, ToolCard, Seg, Verdict, TextResult, BytesResult, Chart, checkOpResult, fmtInt, TabbedWorkspace, HowTo, plural, useStegMobile } from './StegoShared.jsx';

import { decodeWavChannels } from '../lib/stegformats/wav.js';
export { decodeWavChannels };

const fmtTime = (s) => (s < 60 ? `${s.toFixed(3)} s` : `${Math.floor(s / 60)}:${(s % 60).toFixed(2).padStart(5, '0')}`);
const chName = (c, n) => (n === 2 ? (c === 0 ? 'Left' : 'Right') : n === 1 ? 'Mono' : `Channel ${c + 1}`);

// ---------------------------------------------------------------------------
// Sources: Left / Right / Mid / Side / each channel / mix
// ---------------------------------------------------------------------------
export function sourceOptions(wav) {
  const opts = wav.floats.map((_, c) => ({ value: String(c), label: chName(c, wav.channels) }));
  if (wav.channels === 2) opts.push({ value: 'mid', label: 'Mid (L+R)', title: 'Average of both channels' }, { value: 'side', label: 'Side (L-R)', title: 'Left minus right: cancels everything common to both channels' });
  else if (wav.channels > 2) opts.push({ value: 'mix', label: 'Mix' });
  return opts;
}
const sourceLabel = (wav, src) => (sourceOptions(wav).find((o) => o.value === src) || {}).label || src;

/** Float samples (-1..1) for a source. */
function sourceSamples(wav, src) {
  if (src === 'mid' || src === 'mix') {
    const m = new Float32Array(wav.frames);
    for (let c = 0; c < wav.channels; c++) for (let i = 0; i < wav.frames; i++) m[i] += wav.floats[c][i] / wav.channels;
    return m;
  }
  if (src === 'side') {
    const d = new Float32Array(wav.frames);
    for (let i = 0; i < wav.frames; i++) d[i] = wav.floats[0][i] - wav.floats[1][i];
    return d;
  }
  return wav.floats[parseInt(src, 10)] || wav.floats[0];
}

/** Integer samples for a source (side = L - R, whose LSB is LSB(L) xor LSB(R)). */
function sourceInts(wav, src) {
  if (src === 'side') return Int32Array.from(wav.ints[0], (v, i) => v - wav.ints[1][i]);
  if (src === 'mid' || src === 'mix') { const m = new Int32Array(wav.frames); for (let i = 0; i < wav.frames; i++) { let s = 0; for (let c = 0; c < wav.channels; c++) s += wav.ints[c][i]; m[i] = Math.floor(s / wav.channels); } return m; }
  return wav.ints[parseInt(src, 10)] || wav.ints[0];
}

/** Mono 16-bit WAV carrier of a source (for the tone decoders). */
function sourceCarrier(wav, src) {
  const f = sourceSamples(wav, src);
  const n = f.length;
  const buf = new ArrayBuffer(44 + n * 2); const v = new DataView(buf); const u = new Uint8Array(buf);
  const w = (o, t) => { for (let i = 0; i < t.length; i++) u[o + i] = t.charCodeAt(i); };
  w(0, 'RIFF'); v.setUint32(4, 36 + n * 2, true); w(8, 'WAVE'); w(12, 'fmt '); v.setUint32(16, 16, true); v.setUint16(20, 1, true); v.setUint16(22, 1, true);
  v.setUint32(24, wav.sampleRate, true); v.setUint32(28, wav.sampleRate * 2, true); v.setUint16(32, 2, true); v.setUint16(34, 16, true); w(36, 'data'); v.setUint32(40, n * 2, true);
  for (let i = 0; i < n; i++) { const x = Math.round(Math.max(-1, Math.min(1, f[i])) * 32767); v.setInt16(44 + i * 2, x, true); }
  return encodeAudioCarrier(u);
}

function SourceBar({ wav, source, setSource, coverage, openAt }) {
  const [goTo, setGoTo] = useState('');
  const go = () => { const m = /^(?:(\d+):)?(\d+(?:\.\d+)?)$/.exec(goTo.trim()); if (m && openAt) openAt((+(m[1] || 0)) * 60 + +m[2]); };
  return (
    <div className="sa-chbar">
      <div className="sa-chbar-group">
        <span className="sa-flabel">Channel</span>
        <Seg value={source} onChange={setSource} options={sourceOptions(wav)} />
      </div>
      {openAt && coverage && coverage.totalSec ? (
        <label className="sa-ctl"><span className="sa-flabel">Window at</span>
          <input className="sa-input sm" style={{ width: '5.5rem' }} placeholder="mm:ss" value={goTo} onChange={(e) => setGoTo(e.target.value)} onKeyDown={(e) => { if (e.key === 'Enter') go(); }} aria-label="Start time of the audio window (mm:ss)" />
          <button type="button" className="sa-btn sm" onClick={go} disabled={!goTo.trim()}>Open</button>
        </label>
      ) : null}
      <span className="sa-gap" />
      <span className="sa-muted sa-small">{wav.channels} ch - {fmtInt(wav.sampleRate)} Hz - {wav.isFloat ? 'float' : `${wav.bits}-bit`} - {coverage && coverage.totalSec ? <>{fmtTime(coverage.totalSec)} <span title="audio tools analyse a 16 MB window of this large file">(analysing the {coverage.label})</span></> : fmtTime(wav.duration)}</span>
    </div>
  );
}

// ---------------------------------------------------------------------------
function Waveform({ wav, source }) {
  const canvasRef = useRef(null);
  const wrapRef = useRef(null);
  const [width, setWidth] = useState(900);
  const [zoom, setZoom] = useState(1);
  const [start, setStart] = useState(0);
  const [hover, setHover] = useState(null);
  const [all, setAll] = useState(false);
  const lanes = useMemo(() => {
    const COLORS = ['#9d7be0', '#4fbf6a', '#5a7fe0', '#e0a35a', '#e05a5a', '#5ac8e0'];
    if (!all) return [{ label: sourceLabel(wav, source), data: sourceSamples(wav, source), color: source === 'side' ? '#ff6b35' : '#9d7be0' }];
    const l = wav.floats.map((f, c) => ({ label: chName(c, wav.channels), data: f, color: COLORS[c % COLORS.length] }));
    if (wav.channels === 2) l.push({ label: 'Side (L-R)', data: sourceSamples(wav, 'side'), color: '#ff6b35' });
    return l;
  }, [wav, source, all]);
  const laneH = all ? 90 : 160;
  const height = lanes.length * laneH;
  const visible = Math.max(16, Math.floor(wav.frames / zoom));
  const maxStart = Math.max(0, wav.frames - visible);
  const s0 = Math.min(start, maxStart);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => setWidth(Math.max(300, el.clientWidth)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const c = canvasRef.current;
    if (!c) return;
    const dpr = window.devicePixelRatio || 1;
    c.width = width * dpr; c.height = height * dpr; c.style.width = `${width}px`; c.style.height = `${height}px`;
    const ctx = c.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    lanes.forEach((lane, li) => {
      const top = li * laneH, mid = top + laneH / 2;
      ctx.strokeStyle = 'rgba(255,255,255,0.08)'; ctx.beginPath(); ctx.moveTo(0, top + laneH - 0.5); ctx.lineTo(width, top + laneH - 0.5); ctx.stroke();
      ctx.strokeStyle = 'rgba(255,255,255,0.12)'; ctx.beginPath(); ctx.moveTo(0, mid + 0.5); ctx.lineTo(width, mid + 0.5); ctx.stroke();
      ctx.fillStyle = lane.color;
      const per = visible / width;
      for (let x = 0; x < width; x++) {
        const a = s0 + Math.floor(x * per), e = Math.min(wav.frames, Math.max(a + 1, s0 + Math.floor((x + 1) * per)));
        let mn = 1, mx = -1;
        for (let i = a; i < e; i++) { const v = lane.data[i]; if (v < mn) mn = v; if (v > mx) mx = v; }
        if (mx < mn) continue;
        const y1 = mid - Math.max(-1, Math.min(1, mx)) * (laneH / 2 - 4);
        const y2 = mid - Math.max(-1, Math.min(1, mn)) * (laneH / 2 - 4);
        ctx.fillRect(x, y1, 1, Math.max(1, y2 - y1));
      }
      ctx.fillStyle = 'rgba(255,255,255,0.85)'; ctx.font = '14px Inter, sans-serif'; ctx.fillText(lane.label, 8, top + 17);
    });
    if (hover != null) { ctx.strokeStyle = 'rgba(255,255,255,0.5)'; ctx.beginPath(); ctx.moveTo(hover + 0.5, 0); ctx.lineTo(hover + 0.5, height); ctx.stroke(); }
  }, [lanes, width, height, laneH, s0, visible, wav.frames, hover]);

  const hoverFrame = hover != null ? Math.min(wav.frames - 1, s0 + Math.floor((hover / width) * visible)) : null;
  return (
    <ToolCard title="Waveform" desc="Amplitude over time for the channel chosen in the channel bar. Side (L-R) cancels everything common to both channels, which exposes content hidden in only one of them."
      actions={(
        <>
          <label className="sa-inline"><input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} /> All channels</label>
          <Seg small value={zoom} onChange={(z) => { setZoom(z); setStart(Math.max(0, Math.min(wav.frames - Math.floor(wav.frames / z), s0))); }} options={[1, 2, 4, 8, 16, 64, 256, 1024].map((z) => ({ value: z, label: `${z}x` }))} />
        </>
      )}>
      <div className="sa-wave" ref={wrapRef}>
        <canvas ref={canvasRef} onMouseMove={(e) => setHover(Math.floor(e.clientX - e.currentTarget.getBoundingClientRect().left))} onMouseLeave={() => setHover(null)} />
      </div>
      {zoom > 1 && <input className="sa-scroll" type="range" min="0" max={maxStart} step={Math.max(1, Math.floor(visible / 50))} value={s0} onChange={(e) => setStart(parseInt(e.target.value, 10))} aria-label="Scroll waveform" />}
      <div className="sa-inspector">
        {hoverFrame != null ? (
          <>
            <span className="sa-px-pos">{fmtTime(hoverFrame / wav.sampleRate)} - sample {fmtInt(hoverFrame)}</span>
            {wav.ints.map((iv, c) => <span key={c} className="sa-px-ch">{chName(c, wav.channels)} {iv[hoverFrame]} <b title="least significant bit">LSB {iv[hoverFrame] & 1}</b></span>)}
          </>
        ) : <span className="sa-muted">{fmtTime(s0 / wav.sampleRate)} - {fmtTime((s0 + visible) / wav.sampleRate)} of {fmtTime(wav.duration)}</span>}
      </div>
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
const VIRIDIS = [[68, 1, 84], [72, 36, 117], [64, 71, 136], [51, 99, 141], [40, 125, 142], [31, 150, 139], [53, 174, 120], [93, 185, 99], [145, 194, 66], [253, 231, 37]];
function cmap(name, t) {
  const v = t < 0 ? 0 : t > 1 ? 1 : t;
  if (name === 'viridis') { const x = v * (VIRIDIS.length - 1), i = Math.floor(x), f = x - i, a = VIRIDIS[i], b = VIRIDIS[Math.min(i + 1, VIRIDIS.length - 1)]; return [a[0] + (b[0] - a[0]) * f, a[1] + (b[1] - a[1]) * f, a[2] + (b[2] - a[2]) * f]; }
  if (name === 'hot') return [Math.min(1, v * 3) * 255, Math.min(1, Math.max(0, v * 3 - 1)) * 255, Math.min(1, Math.max(0, v * 3 - 2)) * 255];
  if (name === 'inverted') { const g = (1 - v) * 255; return [g, g, g]; }
  const g = v * 255; return [g, g, g];
}
const mel = (f) => 2595 * Math.log10(1 + f / 700);
const melInv = (m) => 700 * (Math.pow(10, m / 2595) - 1);

/** Frequency (Hz) of output row r (0 = bottom) for the chosen scale. */
function rowFrequency(scale, r, rows, fLo, fHi) {
  const t = rows <= 1 ? 0 : r / (rows - 1);
  if (scale === 'log') { const lo = Math.max(20, fLo); return lo * Math.pow(fHi / lo, t); }
  if (scale === 'mel') return melInv(mel(fLo) + t * (mel(fHi) - mel(fLo)));
  return fLo + t * (fHi - fLo);
}

async function computeSpectrogram(samples, sr, opt, progress) {
  const N = opt.fft;
  let hop = Math.max(1, Math.round(N * (1 - opt.overlap)));
  const binHz = sr / N;
  const fLo = Math.max(0, opt.fMin), fHi = Math.min(opt.fMax, sr / 2);
  const b0 = Math.max(0, Math.floor(fLo / binHz));
  const b1 = Math.min(N / 2, Math.ceil(fHi / binHz));
  const nb = Math.max(1, b1 - b0 + 1);
  // At most 512 output rows: each row takes the maximum over the bins it covers, so a
  // one-bin tone line never disappears when the image is scaled down to fit.
  const rows = Math.min(512, opt.scale === 'linear' ? nb : Math.max(256, nb));
  let frames = samples.length >= N ? 1 + Math.floor((samples.length - N) / hop) : 0;
  if (frames === 0) throw new Error(`Audio is shorter than one ${N}-sample window.`);
  let note = '';
  const maxCols = Math.min(16000, Math.floor(24e6 / Math.max(rows, nb)));
  if (frames > maxCols) {
    hop = Math.ceil((samples.length - N) / (maxCols - 1));
    frames = 1 + Math.floor((samples.length - N) / hop);
    note = `Hop raised to ${hop} samples to keep the image at ${fmtInt(frames)} columns (whole file covered).`;
  }
  const win = new Float64Array(N);
  for (let i = 0; i < N; i++) win[i] = 0.5 - 0.5 * Math.cos((2 * Math.PI * i) / (N - 1));
  const mags = new Float32Array(frames * nb);
  const re = new Float64Array(N), im = new Float64Array(N);
  let maxV = 1e-12;
  let t0 = performance.now();
  for (let f = 0; f < frames; f++) {
    const st = f * hop;
    for (let i = 0; i < N; i++) { re[i] = (samples[st + i] || 0) * win[i]; im[i] = 0; }
    fftRadix2(re, im, false);
    for (let r = 0; r < nb; r++) { const m = Math.hypot(re[b0 + r], im[b0 + r]); mags[f * nb + r] = m; if (m > maxV) maxV = m; }
    if (performance.now() - t0 > 25) { progress(f, frames, 'Rendering spectrogram'); await yieldUI(); t0 = performance.now(); }
  }
  // Output row -> fractional bin for the frequency scale.
  const rowBin = new Float32Array(rows);
  for (let r = 0; r < rows; r++) rowBin[r] = Math.max(0, Math.min(nb - 1, rowFrequency(opt.scale, r, rows, b0 * binHz, b1 * binHz) / binHz - b0));
  // Bin span [lo, hi] of each row (half-way to the neighbouring rows).
  const rowLo = new Int32Array(rows), rowHi = new Int32Array(rows);
  for (let r = 0; r < rows; r++) {
    const lo = r > 0 ? (rowBin[r - 1] + rowBin[r]) / 2 : 0, hi = r < rows - 1 ? (rowBin[r] + rowBin[r + 1]) / 2 : nb - 1;
    rowLo[r] = Math.max(0, Math.ceil(lo)); rowHi[r] = Math.min(nb - 1, Math.floor(hi));
  }
  const W = frames, H = rows;
  const rgba = new Uint8ClampedArray(W * H * 4);
  const topDb = 20 * Math.log10(maxV);
  for (let f = 0; f < frames; f++) {
    for (let r = 0; r < rows; r++) {
      let m;
      if (rowHi[r] >= rowLo[r]) { m = 0; for (let k = rowLo[r]; k <= rowHi[r]; k++) { const v = mags[f * nb + k]; if (v > m) m = v; } }
      else { const fb = rowBin[r], i0 = Math.floor(fb), i1 = Math.min(nb - 1, i0 + 1), fr = fb - i0; m = mags[f * nb + i0] * (1 - fr) + mags[f * nb + i1] * fr; }
      const t = opt.intensity === 'db' ? (20 * Math.log10(m + 1e-12) - (topDb - opt.range)) / opt.range : Math.pow(m / maxV, 1 / opt.gamma);
      const [cr, cg, cb] = cmap(opt.cmap, t);
      const o = ((H - 1 - r) * W + f) * 4;
      rgba[o] = cr; rgba[o + 1] = cg; rgba[o + 2] = cb; rgba[o + 3] = 255;
    }
    if ((f & 1023) === 1023 && performance.now() - t0 > 25) { await yieldUI(); t0 = performance.now(); }
  }
  return { img: { data: rgba, width: W, height: H }, hop, binHz, b0, b1, rows, frames, note, scale: opt.scale, fft: N };
}

function Spectrogram({ wav, name, source, setSource }) {
  const tool = useTool();
  const [cmp, setCmp] = useState('none');
  const [fft, setFft] = useState(() => (wav.sampleRate > 32000 ? 2048 : 1024));
  const [overlap, setOverlap] = useState(0.75);
  const [scale, setScale] = useState('linear');
  const [cm, setCm] = useState('viridis');
  const [intensity, setIntensity] = useState('db');
  const [range, setRange] = useState(80);
  const [gamma, setGamma] = useState(2);
  const [fMin, setFMin] = useState(0);
  const [fMax, setFMax] = useState(Math.floor(wav.sampleRate / 2));
  const [stretch, setStretch] = useState('auto');
  const [res, setRes] = useState(null);
  const sources = sourceOptions(wav);
  // Phone: the display settings live in a full-screen sheet opened from the bottom bar.
  const mob = useStegMobile();
  const { setSecondary } = mob;
  useEffect(() => { setSecondary({ label: 'Display', sheet: 'display', tab: 'Spectrogram' }); return () => setSecondary(null); }, [setSecondary]);

  const run = (o = {}) => tool.run(async (progress) => {
    const lo = o.fMin ?? fMin, hi = o.fMax ?? fMax;
    const opt = { fft, overlap, cmap: cm, scale, intensity, range, gamma, fMin: Math.max(0, +lo || 0), fMax: Math.max(1, +hi || wav.sampleRate / 2) };
    if (opt.fMax <= opt.fMin) throw new Error('Maximum frequency must be above the minimum.');
    const a = await computeSpectrogram(sourceSamples(wav, source), wav.sampleRate, opt, progress);
    const b = cmp !== 'none' && cmp !== source ? await computeSpectrogram(sourceSamples(wav, cmp), wav.sampleRate, opt, progress) : null;
    setRes({ a, b, srcLabel: sourceLabel(wav, source), cmpLabel: b ? sourceLabel(wav, cmp) : null });
  });

  // Renders on load and whenever the display settings change.
  useEffect(() => { run(); }, [source, cmp, fft, overlap, scale, cm, intensity]); // eslint-disable-line react-hooks/exhaustive-deps

  const describe = useCallback((x, y) => {
    if (!res) return '';
    const s = res.a;
    const t = (x * s.hop + s.fft / 2) / wav.sampleRate;
    const f = rowFrequency(s.scale, s.rows - 1 - y, s.rows, s.b0 * s.binHz, s.b1 * s.binHz);
    return `${fmtTime(t)} - ${f.toFixed(1)} Hz`;
  }, [res, wav.sampleRate]);

  return (
    <ToolCard title="Spectrogram" tool={tool}
      desc="Frequency (vertical, low at the bottom) over time (horizontal). Images and text are often drawn into the spectrum of an ordinary sound. Larger windows sharpen frequency, smaller ones sharpen timing. Log and mel scales stretch the low frequencies. Shift+drag on the image zooms into a selection; the wheel zooms, dragging pans."
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Render</button>}>
      {res && (
        <>
          <StegoImageViewer left={res.a.img} right={res.b?.img} leftLabel={`Spectrogram: ${res.srcLabel}`} rightLabel={res.cmpLabel ? `Spectrogram: ${res.cmpLabel}` : 'Result'} name={`${name}_spectrogram`} describe={describe}
            axes={{ x: (c) => fmtTime((c * res.a.hop + res.a.fft / 2) / wav.sampleRate), y: (r) => { const f = rowFrequency(res.a.scale, res.a.rows - 1 - r, res.a.rows, res.a.b0 * res.a.binHz, res.a.b1 * res.a.binHz); return f >= 1000 ? `${(f / 1000).toFixed(f >= 10000 ? 0 : 1)} kHz` : `${Math.round(f)} Hz`; } }}
            fill={stretch === 'auto'} aspect={stretch === 'auto' ? 1 : stretch} />
          <p className="sa-muted sa-small">{res.a.img.width} x {res.a.img.height}px - column every {(res.a.hop / wav.sampleRate * 1000).toFixed(1)} ms{res.a.scale === 'linear' ? `, row every ${(((res.a.b1 - res.a.b0 + 1) * res.a.binHz) / res.a.rows).toFixed(1)} Hz` : `, ${res.a.scale} frequency axis`}. {res.a.note}</p>
        </>
      )}
      <div className="steg-msheet" data-msheet={mob.sheet === 'display' ? 'open' : undefined}>
      <div className="mobile-sheet-head"><span>Display</span><button type="button" className="sa-btn" onClick={() => mob.setSheet(null)}>Close</button></div>
      <div className="sa-spec-controls">
        {sources.length > 1 && <label className="sa-ctl"><span>Compare with</span><Seg small value={cmp} onChange={setCmp} options={[{ value: 'none', label: 'None' }, ...sources.filter((x) => x.value !== source)]} /></label>}
        <label className="sa-ctl"><span>Window</span><Seg small value={fft} onChange={setFft} options={[256, 512, 1024, 2048, 4096, 8192].map((v) => ({ value: v, label: String(v) }))} /></label>
        <label className="sa-ctl"><span>Overlap</span><Seg small value={overlap} onChange={setOverlap} options={[0, 0.5, 0.75, 0.875].map((v) => ({ value: v, label: `${v * 100}%` }))} /></label>
        <label className="sa-ctl"><span>Frequency scale</span><Seg small value={scale} onChange={setScale} options={[{ value: 'linear', label: 'Linear' }, { value: 'log', label: 'Log' }, { value: 'mel', label: 'Mel' }]} /></label>
        <label className="sa-ctl"><span>Colors</span><Seg small value={cm} onChange={setCm} options={[{ value: 'viridis', label: 'Viridis' }, { value: 'grey', label: 'Grey' }, { value: 'inverted', label: 'Inverted' }, { value: 'hot', label: 'Hot' }]} /></label>
        <label className="sa-ctl"><span>Intensity</span>
          <span className="sa-row">
            <Seg small value={intensity} onChange={setIntensity} options={[{ value: 'db', label: 'dB' }, { value: 'linear', label: 'Linear' }]} />
            {intensity === 'db'
              ? <input type="range" min="20" max="140" step="5" value={range} onChange={(e) => setRange(+e.target.value)} onMouseUp={run} onKeyUp={run} title={`${range} dB range`} />
              : <input type="range" min="1" max="6" step="0.5" value={gamma} onChange={(e) => setGamma(+e.target.value)} onMouseUp={run} onKeyUp={run} title={`gamma ${gamma}`} />}
            <span className="sa-muted">{intensity === 'db' ? `${range} dB` : `gamma ${gamma}`}</span>
          </span>
        </label>
        <label className="sa-ctl"><span>Hz</span>
          <span className="sa-row">
            <input className="sa-input sm" type="number" min="0" value={fMin} onChange={(e) => setFMin(e.target.value)} onBlur={run} />
            <span className="sa-muted">-</span>
            <input className="sa-input sm" type="number" min="1" value={fMax} onChange={(e) => setFMax(e.target.value)} onBlur={run} />
            <button type="button" className="sa-btn sm" onClick={() => { const hi = Math.floor(wav.sampleRate / 2); setFMin(0); setFMax(hi); run({ fMin: 0, fMax: hi }); }}>Full</button>
          </span>
        </label>
        <label className="sa-ctl"><span>Stretch</span><Seg small value={stretch} onChange={setStretch} options={[{ value: 'auto', label: 'Auto' }, ...[1, 2, 4, 8].map((v) => ({ value: v, label: `${v}x` }))]} /></label>
      </div>
      </div>
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
function LossyNote({ format }) {
  return (
    <div className="sa-stack">
      <div className="sa-detect-line"><Verdict level="clean">Not applicable: {format}{/re-synthesised/.test(format) ? "" : " is lossy"}</Verdict></div>
      <HowTo>Sample-LSB analysis only applies to lossless PCM. The decoder re-creates the samples of a lossy file, so their least significant bits carry nothing from the original and no LSB verdict is shown. Use Structure for data hidden in the container.</HowTo>
    </div>
  );
}

function LsbStats({ wav, source, coverage }) {
  const span = coverage ? `the ${coverage.label}` : 'whole file';
  const tool = useTool();
  const [res, setRes] = useState(null);
  const run = () => tool.run(async (progress) => {
    progress(0, 1, `Chi-square on ${sourceLabel(wav, source)}`);
    await yieldUI();
    const ints = sourceInts(wav, source);
    const bits = wav.bits === 8 && !wav.isFloat && source !== 'side' ? 8 : 16;
    const src = bits === 8 ? Int32Array.from(ints, (v) => v - 128) : (wav.bits > 16 && !wav.isFloat ? Int32Array.from(ints, (v) => (v & 0xffff) - 32768) : (source === 'side' ? Int32Array.from(ints, (v) => Math.max(-32768, Math.min(32767, v))) : ints));
    let ones = 0; for (let i = 0; i < ints.length; i++) ones += ints[i] & 1;
    setRes({ ...lsbChiData(src, bits), onesRaw: ones, label: sourceLabel(wav, source) });
  });
  useEffect(() => { run(); }, [source]); // eslint-disable-line react-hooks/exhaustive-deps
  const LV = { detected: 'LSB pair signature', inconclusive: 'inconclusive statistic', clean: 'no LSB signature' };
  const p = res;
  return (
    <ToolCard title={`LSB statistics - ${sourceLabel(wav, source)}`} tool={tool}
      desc="Chi-square test on the sample values: replacing LSBs with message bits equalises the value pairs (2k, 2k+1). A control on the shifted pairs (2k+1, 2k+2), which embedding leaves alone, separates that from audio whose histogram is simply smooth - common for 16-bit recordings, where the test is usually inconclusive and LSB extraction is the better check. Growing prefixes are tested too, so a message written from the start shows up even when it fills part of the file.">
      {p && (
        <div className="sa-vcard">
          <div className="sa-vcard-head"><h5>{p.label}</h5><Verdict level={p.level === 'detected' ? 'possible' : p.level}>{LV[p.level]}</Verdict></div>
          {p.prefixHit > 0 && p.level === 'detected' && !(p.p > 0.5 && p.pControl < 0.1)
            ? <div className="sa-big">{p.curve[Math.round(p.prefixHit * 20) - 1].toFixed(3)}<small> p over the first {Math.round(p.prefixHit * 100)}% ({span} {p.p.toFixed(3)})</small></div>
            : <div className="sa-big">{p.p.toFixed(3)}<small> p ({span})</small></div>}
          <p className="sa-vline">Control p {p.pControl.toFixed(3)} - LSB = 1 in {((p.onesRaw / Math.max(1, p.total)) * 100).toFixed(2)}% of {plural(p.total, 'sample')}</p>
          <HowTo label="Why this verdict">{p.reason.charAt(0).toUpperCase() + p.reason.slice(1)}.</HowTo>
          <Chart kind="line" height={80} yMax={1} series={[{ values: p.curve, color: '#9d7be0', label: 'p' }, { values: p.control, color: '#ff6b35', label: 'control' }]}
            markers={[{ value: 0.5, color: 'rgba(255,255,255,0.3)' }]} xLabel={(i) => `first ${(i + 1) * 5}% of samples`} yLabel="p (purple) and control (orange) over a growing share of the file" />
        </div>
      )}
    </ToolCard>
  );
}

function AudioLsbExtract({ wav, name, source, setSource }) {
  const tool = useTool();
  const [bits, setBits] = useState(1);
  const [bitFirst, setBitFirst] = useState('msb');
  const [skip, setSkip] = useState(0);
  const [interleave, setInterleave] = useState(false);
  const [res, setRes] = useState(null);

  const run = (o = { bits, bitFirst, skip, interleave, source }) => tool.run(async (progress) => {
    progress(0, 1, 'Extracting sample LSBs');
    await yieldUI();
    const streams = o.interleave ? wav.ints : [sourceInts(wav, o.source)];
    const nb = Math.max(1, Math.min(8, o.bits));
    const sk = Math.max(0, parseInt(o.skip, 10) || 0);
    const out = new Uint8Array(Math.floor((Math.max(0, wav.frames - sk) * streams.length * nb) / 8));
    let cur = 0, n = 0, pos = 0;
    for (let i = sk; i < wav.frames && pos < out.length; i++) {
      for (const st of streams) {
        const v = st[i];
        for (let k = 0; k < nb; k++) {
          const bit = (v >> k) & 1;
          if (o.bitFirst === 'lsb') cur |= bit << n; else cur = (cur << 1) | bit;
          if (++n === 8) { out[pos++] = cur & 0xff; cur = 0; n = 0; if (pos >= out.length) break; }
        }
      }
    }
    setRes({ bytes: out, o: { ...o, bits: nb, skip: sk } });
  });

  return (
    <ToolCard title={`LSB extraction - ${interleave ? 'all channels interleaved' : sourceLabel(wav, source)}`} tool={tool}
      desc="Packs the lowest bit(s) of each sample of the selected channel into bytes. Embed mode writes 1 bit per sample into the left channel, MSB first, after the first 1000 frames, with a 32-bit length header. Side (L-R) gives LSB(L) xor LSB(R)."
      actions={(
        <>
          <button type="button" className="sa-btn" onClick={() => { setSource('0'); setBits(1); setBitFirst('msb'); setSkip(1000); setInterleave(false); run({ source: '0', bits: 1, bitFirst: 'msb', skip: 1000, interleave: false }); }}>Use Embed-mode layout</button>
          <button type="button" className="sa-btn primary" onClick={() => run()} disabled={tool.busy}><Play size={13} /> Extract</button>
        </>
      )}>
      <div className="sa-spec-controls">
        <label className="sa-ctl"><span>Bits per sample</span><Seg small value={bits} onChange={setBits} options={[1, 2, 3, 4].map((v) => ({ value: v, label: String(v) }))} /></label>
        <label className="sa-ctl"><span>Bit order</span><Seg small value={bitFirst} onChange={setBitFirst} options={[{ value: 'msb', label: 'MSB first' }, { value: 'lsb', label: 'LSB first' }]} /></label>
        <label className="sa-ctl"><span>Skip frames</span><input className="sa-input sm" type="number" min="0" value={skip} onChange={(e) => setSkip(e.target.value)} /></label>
        {wav.channels > 1 && <label className="sa-ctl"><span>Channels</span><span className="sa-row"><input type="checkbox" checked={interleave} onChange={(e) => setInterleave(e.target.checked)} /> interleave all</span></label>}
      </div>
      {res && <BytesResult bytes={res.bytes} name={`${name}_audio_lsb`} />}
    </ToolCard>
  );
}

function Decoders({ wav, source }) {
  const dtmf = useTool();
  const morse = useTool();
  const [d, setD] = useState(null);
  const [m, setM] = useState(null);
  const label = sourceLabel(wav, source);
  const runAll = () => {
    const carrier = sourceCarrier(wav, source);
    dtmf.run(async (p) => { p(0, 1, 'Decoding DTMF'); setD(checkOpResult(dtmfDecode(carrier, 'auto'), 'DTMF')); });
    morse.run(async (p) => { p(0, 1, 'Decoding Morse'); setM(checkOpResult(morseAudioDecode(carrier, 'auto'), 'Morse')); });
  };
  useEffect(() => { runAll(); }, [source]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <div className="sa-stack">
      <ToolCard title={`DTMF (keypad tones) - ${label}`} tool={dtmf}
        desc="Dual-tone keypad digits found with a Goertzel filter bank in 20 ms windows. Hidden phone numbers, PINs or numeric codes are a common audio trick.">
        {d != null && (<><div className="sa-headline">{(/DTMF digits:\s*(.*)/.exec(d) || [])[1]}</div><TextResult text={d} filename="dtmf.txt" rows={3} /></>)}
      </ToolCard>
      <ToolCard title={`Morse code - ${label}`} tool={morse}
        desc="Follows the tone envelope in 5 ms frames, separates dots, dashes and gaps from the shortest tone and decodes the text. Works best on a single clean tone.">
        {m != null && (<><div className="sa-headline">{(/Morse decode:\s*(.*)/.exec(m) || [])[1]}</div><TextResult text={m} filename="morse.txt" rows={3} /></>)}
      </ToolCard>
    </div>
  );
}

function StructureTab({ bytes, name, format, au }) {
  return (
    <>
      {/^MP3/.test(format) && <Mp3BitsCard au={au} bytes={bytes} name={name} />}
      {format === 'WAV' ? <ContainerStructure bytes={bytes} name={name} /> : <MediaStructurePanel bytes={bytes} name={name} />}
      <RawBytesTools bytes={bytes} name={name} />
    </>
  );
}

// ---------------------------------------------------------------------------
export default function StegoAnalysisAudio({ wavBytes: origWav, fileBytes, fileName, lossy: origLossy = false, format = 'WAV', decodeError, analysis, embedded }) {
  const base = useMemo(() => (fileName || 'audio').replace(/\.[^.]+$/, ''), [fileName]);
  const au = useAu();
  // Working buffer: a transformed / demodulated version can replace the audio under analysis.
  const [working, setWorking] = useState(null); // { bytes, label, n }
  const wavBytes = working ? working.bytes : origWav;
  const lossy = working ? true : origLossy;
  const parsed = useMemo(() => {
    if (!wavBytes) return { error: decodeError || 'no decodable audio' };
    try { return { wav: decodeWavChannels(wavBytes) }; } catch (e) {
      // Formats the simple reader does not cover (A-law, mu-law, extensible, RF64): the library parser.
      if (au) { try { const w = au.parseWav(wavBytes); if (w.ok && w.channels) return { wav: decodeWavChannels(au.writeWav(w.channels, w.sampleRate, 16)), converted: true }; } catch (e2) { /* fall through */ } }
      return { error: e.message };
    }
  }, [wavBytes, decodeError, au]);
  const [source, setSource] = useState('0');
  const pcm = useMemo(() => (parsed.wav ? sourceSamples(parsed.wav, source) : null), [parsed, source]);
  const bytes = fileBytes || wavBytes;
  const ctx = { bytes, name: base, analysis, wav: parsed.wav, source, setSource, lossy };

  if (parsed.error) {
    // Undecodable: structure and byte-level tools still work.
    const tabs = tabsFor('audio', [
      { id: 'structure', label: 'Structure', render: () => <StructureTab bytes={bytes} name={base} format={format} au={au} /> },
    ], ctx);
    return (
      <div className="sa-workspace">
        <div className="sa-error">Detected {format}, but {parsed.error}. Container and hidden-data tools still work below.</div>
        <TabbedWorkspace tabs={tabs} ctx={ctx} />
      </div>
    );
  }
  const { wav } = parsed;
  const lsbTab = lossy
    ? () => <LossyNote format={working ? `this ${working.label.toLowerCase()} audio (re-synthesised)` : format} />
    : (c) => (
      <>
        {format !== 'WAV' && <div className="sa-note">Decoded by the browser to 16-bit PCM: exact for 16-bit sources; deeper sources lose their lowest bits.</div>}
        <LsbStats wav={wav} source={c.source} coverage={analysis && analysis.coverage} />
        <LsbScanCard au={au} wavBytes={wavBytes} name={base} />
        <AudioLsbExtract wav={wav} name={base} source={c.source} setSource={setSource} />
      </>
    );
  const tabs = tabsFor('audio', [
    { id: 'spec', label: 'Spectrogram', render: (c) => <Spectrogram wav={wav} name={base} source={c.source} setSource={setSource} /> },
    { id: 'wave', label: 'Waveform', render: (c) => <Waveform wav={wav} source={c.source} /> },
    au
      ? { id: 'signals', label: 'Signals', render: (c) => <SignalsTab au={au} pcm={pcm} rate={wav.sampleRate} label={sourceLabel(wav, c.source)} name={base} /> }
      : { id: 'decode', label: 'DTMF / Morse', render: (c) => <Decoders wav={wav} source={c.source} /> },
    ...(au ? [{ id: 'sstv', label: 'SSTV', render: (c) => <SstvTab au={au} pcm={pcm} rate={wav.sampleRate} label={sourceLabel(wav, c.source)} name={base} /> }] : []),
    { id: 'lsb', label: 'LSB', render: lsbTab },
    ...(au ? [{ id: 'transform', label: 'Transform', render: (c) => <TransformTab au={au} wav={wav} pcm={pcm} rate={wav.sampleRate} label={sourceLabel(wav, c.source)} name={base} onAnalyse={(b, l) => setWorking((w) => ({ bytes: b, label: l, n: (w ? w.n : 0) + 1 }))} /> }] : []),
    ...(embedded ? [] : [{ id: 'structure', label: 'Structure', render: () => <StructureTab bytes={bytes} name={base} format={format} au={au} /> }]),
    ...libTabFor({ kind: 'audio', bytes, wavBytes, name: base, format, lossy }),
  ], ctx);
  return (
    <div className="sa-workspace">
      {working && <WorkingBanner label={working.label} onBack={() => setWorking(null)} />}
      {analysis && analysis.headNote && <div className="sa-note">{analysis.headNote}</div>}
      <SourceBar wav={wav} source={source} setSource={setSource} coverage={analysis && analysis.coverage} openAt={analysis && analysis.openAt} />
      <TabbedWorkspace key={working ? `w${working.n}` : 'orig'} tabs={tabs} ctx={ctx} info={working ? `${working.label} (from ${format})` : `${format}${origLossy ? ' (lossy)' : ''}`} />
    </div>
  );
}
