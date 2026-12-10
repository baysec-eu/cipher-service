/**
 * Views over the stegpixel library (loaded lazily; every panel renders nothing
 * when the library is missing): bit-field matrix + sweep, known embedding
 * formats with password attempts, PNG / GIF / BMP / TIFF / alpha / 16-bit
 * structure channels, extra detectors with LSB heat maps, Piet, text decoders.
 */

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Play, Square, KeyRound } from 'lucide-react';
import {
  useTool, ToolCard, Seg, Verdict, DataTable, BytesResult, TextResult, Progress, fmtInt, plural } from './StegoShared.jsx';
import { usePasswords, workerCall } from './StegoReport.jsx';

// ---------------------------------------------------------------------------
// Library loading
// ---------------------------------------------------------------------------
const PX = import.meta.glob(['../lib/stegpixel/imageDecode.js', '../lib/stegpixel/bitExtract.js', '../lib/stegpixel/toolExtractors.js', '../lib/stegpixel/structure.js', '../lib/stegpixel/detectors.js', '../lib/stegpixel/piet.js', '../lib/stegpixel/textStego.js']);
let pxPromise = null;
function loadPx() {
  if (!pxPromise) {
    pxPromise = (async () => {
      const keys = Object.keys(PX);
      if (keys.length < 7) return null;
      const mods = await Promise.all(keys.map((k) => PX[k]()));
      return Object.assign({}, ...mods);
    })().catch(() => null);
  }
  return pxPromise;
}
export function usePx() {
  const [px, setPx] = useState(null);
  useEffect(() => { let alive = true; loadPx().then((m) => { if (alive) setPx(m); }); return () => { alive = false; }; }, []);
  return px;
}
/** Decoded image (stegpixel model) of the original file bytes, or null for formats it does not read (JPEG). */
export function usePxImage(px, bytes) {
  return useMemo(() => {
    if (!px || !bytes) return null;
    try { const img = px.decodeImageBytes(bytes); img.fileBytes = bytes; return img; } catch (e) { return null; }
  }, [px, bytes]);
}

const clamped = (rgba) => (rgba instanceof Uint8ClampedArray ? rgba : new Uint8ClampedArray(rgba.buffer, rgba.byteOffset, rgba.length));
const asImage = (rgba, width, height) => ({ data: clamped(rgba), width, height });
const pct = (v) => (Number.isFinite(v) ? `${(v * 100).toFixed(1)}%` : '-');
const num = (v, d = 3) => (Number.isFinite(v) ? v.toFixed(d) : '-');

// ---------------------------------------------------------------------------
// (1) Bit-field matrix and sweep
// ---------------------------------------------------------------------------
const ORDER_LABEL = { xy: 'rows', yx: 'columns', XY: 'rows, right-left, bottom-up', YX: 'columns, bottom-up, right-left', Xy: 'rows, right-left', yX: 'columns, right-left', xY: 'rows, bottom-up', Yx: 'columns, bottom-up', bY: 'stored bytes, bottom-up (BMP)' };

export function BitFieldMatrix({ px, img, bar, name, preset }) {
  const tool = useTool();
  const isBmp = img.format === 'bmp';
  const [channels, setChannels] = useState(bar.order);
  const [bits, setBits] = useState(bar.bits.join(','));
  const [order, setOrder] = useState(bar.scan === 'yx' ? 'yx' : 'xy');
  const [byteOrder, setByteOrder] = useState(bar.bitFirst);
  const [prime, setPrime] = useState(false);
  const [align, setAlign] = useState(false);
  const [step, setStep] = useState(1);
  const [offset, setOffset] = useState(0);
  const [shift, setShift] = useState(0);
  const [invert, setInvert] = useState(false);
  const [limit, setLimit] = useState(0);
  const [res, setRes] = useState(null);
  // Follow the channel bar.
  useEffect(() => { setChannels(bar.order); setBits([...bar.bits].sort((a, b) => b - a).join(',')); setOrder(bar.scan === 'yx' ? 'yx' : 'xy'); setByteOrder(bar.bitFirst); }, [bar.order, bar.bits, bar.scan, bar.bitFirst]);
  // Load a configuration from the sweep.
  useEffect(() => {
    if (!preset) return;
    const c = preset;
    if (typeof c.channels === 'string') setChannels(c.channels);
    setBits(Array.isArray(c.bits) ? c.bits.join(',') : typeof c.bits === 'number' ? Array.from({ length: c.bits }, (_, i) => c.bits - 1 - i).join(',') : String(c.bits && c.bits.mask != null ? `0x${c.bits.mask.toString(16)}` : c.bits));
    setOrder(c.order); setByteOrder(c.bitOrder === 'lsb' ? 'msb' : 'lsb'); setPrime(!!c.prime); setAlign(!!c.pixelAlign);
  }, [preset]);

  const opts = () => {
    const b = bits.trim();
    const bitsOpt = /^0x[0-9a-f]+$/i.test(b) ? { mask: parseInt(b, 16) } : b.split(/[\s,]+/).filter(Boolean).map(Number);
    // Library convention: bitOrder 'lsb' packs the first bit into the byte's MSB.
    return { channels, bits: bitsOpt, order, bitOrder: byteOrder === 'msb' ? 'lsb' : 'msb', prime, pixelAlign: align, step: +step || 1, offset: +offset || 0, shift: +shift || 0, invert, limit: +limit || 0, stripTailZeros: true };
  };
  const run = () => tool.run(async (progress) => {
    progress(0, 1, 'Extracting');
    await new Promise((r) => setTimeout(r, 0));
    const o = opts();
    const data = px.extractBits(img, o);
    setRes({ data, spec: px.specTitle({ ...o, bits: o.bits }) });
  });
  const orders = isBmp ? px.BMP_ALL_ORDERS : px.ALL_ORDERS;
  return (
    <ToolCard title="Bit-field extraction" tool={tool}
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Extract</button>}>
      <div className="sa-spec-controls">
        <label className="sa-ctl" title="Channel order; per-channel bit counts like r3g2b3; i = palette index"><span>Channels</span><input className="sa-input sm mono" value={channels} onChange={(e) => setChannels(e.target.value.toLowerCase().replace(/[^rgbai0-9]/g, ''))} /></label>
        <label className="sa-ctl" title="Bit indexes read from each sample, e.g. 0 or 1,0 or a mask 0x81"><span>Bits</span><input className="sa-input sm mono" value={bits} onChange={(e) => setBits(e.target.value)} /></label>
        <label className="sa-ctl"><span>Order</span>
          <select className="sa-input sm" value={order} onChange={(e) => setOrder(e.target.value)}>
            {orders.map((o) => <option key={o} value={o}>{o} - {ORDER_LABEL[o] || 'bytes'}</option>)}
          </select>
        </label>
        <label className="sa-ctl"><span>Byte packing</span><Seg small value={byteOrder} onChange={setByteOrder} options={[{ value: 'msb', label: 'MSB first' }, { value: 'lsb', label: 'LSB first' }]} /></label>
        <label className="sa-ctl"><span>Step / offset / shift</span>
          <span className="sa-row">
            <input className="sa-input xs" type="number" min="1" value={step} onChange={(e) => setStep(e.target.value)} title="Read every n-th pixel" />
            <input className="sa-input xs" type="number" min="0" value={offset} onChange={(e) => setOffset(e.target.value)} title="Skip the first n pixels" />
            <input className="sa-input xs" type="number" min="0" value={shift} onChange={(e) => setShift(e.target.value)} title="Prepend n zero bits" />
          </span>
        </label>
        <label className="sa-ctl"><span>Limit bytes</span><input className="sa-input xs" type="number" min="0" value={limit} onChange={(e) => setLimit(e.target.value)} title="0 = everything" /></label>
        <label className="sa-ctl"><span>Options</span>
          <span className="sa-row">
            <label className="sa-inline" title="Skip pixels at prime indexes"><input type="checkbox" checked={prime} onChange={(e) => setPrime(e.target.checked)} /> prime</label>
            <label className="sa-inline" title="Start every byte at a pixel boundary"><input type="checkbox" checked={align} onChange={(e) => setAlign(e.target.checked)} /> pixel-aligned</label>
            <label className="sa-inline"><input type="checkbox" checked={invert} onChange={(e) => setInvert(e.target.checked)} /> invert</label>
          </span>
        </label>
      </div>
      {res && <BytesResult bytes={res.data} name={`${name}_${res.spec.replace(/[^a-z0-9]+/gi, '_')}`} note={cfgLabel(res.spec)} />}
    </ToolCard>
  );
}

export function SweepCard({ px, img, name, onLoad }) {
  const [state, setState] = useState(null); // { running, done, total, hits, result }
  const [orders, setOrders] = useState('all');
  const [chans, setChans] = useState('default');
  const [bits, setBits] = useState('1-8');
  const [sel, setSel] = useState(null);
  const signal = useRef({ aborted: false });
  useEffect(() => () => { signal.current.aborted = true; }, []);
  const run = async () => {
    signal.current = { aborted: false };
    setSel(null);
    setState({ running: true, done: 0, total: 0, hits: 0 });
    const r = await px.sweepAsync(img, { orders, channels: chans, bits, limit: 256 }, (p) => setState((s) => ({ ...s, ...p })), signal.current);
    setState({ running: false, result: r });
  };
  const rows = state && state.result ? state.result.results : [];
  return (
    <ToolCard title="Sweep everything"
      actions={(
        <>
          <Seg small value={orders} onChange={setOrders} options={[{ value: 'auto', label: 'Rows only' }, { value: 'all', label: 'All 8 orders' }]} />
          <Seg small value={chans} onChange={setChans} options={[{ value: 'default', label: 'Common channels' }, { value: 'permutations', label: 'All permutations' }]} />
          <Seg small value={bits} onChange={setBits} options={[{ value: '1', label: '1 bit' }, { value: '1-2', label: '1-2 bits' }, { value: '1-8', label: '1-8 bits' }]} />
          {state && state.running
            ? <button type="button" className="sa-btn" onClick={() => { signal.current.aborted = true; }}><Square size={12} /> Cancel</button>
            : <button type="button" className="sa-btn primary" onClick={run}><Play size={13} /> Sweep</button>}
        </>
      )}>
      {state && state.running && <Progress busy progress={{ done: state.done, total: state.total, label: `Testing configurations ${fmtInt(state.done)} / ${fmtInt(state.total)} - ${state.hits || 0} hits` }} />}
      {state && state.result && state.result.cancelled && <p className="sa-muted">Canceled.</p>}
      {state && state.result && !state.result.cancelled && (
        <>
          <p className="sa-muted">{plural(rows.length, 'ranked hit')} from {fmtInt(state.result.total)} configurations ({fmtInt(state.result.duplicates)} duplicates merged). Click a row for its bytes.</p>
          <DataTable maxHeight={320} onRowClick={(r) => setSel(r)} rowClass={(r) => (sel === r ? 'selected' : '')}
            columns={[
              { key: 'score', label: 'Score', mono: true, align: 'right' },
              { key: 'title', label: 'Configuration', mono: true, render: (r) => <span title="bits, channels, packing order in the byte, scan order">{cfgLabel(r.title)}</span> },
              { key: 'labels', label: 'Found', render: (r) => (r.labels || []).join(', ') },
              { key: 'prev', label: 'Start', render: (r) => <span className="sa-mono sa-wrap">{(r.text || '').slice(0, 80) || Array.from(r.data.subarray(0, 40), (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('')}</span> },
            ]}
            rows={rows} />
          {sel && (
            <div className="sa-mt">
              <div className="sa-row"><span className="sa-mono">{cfgLabel(sel.title)}</span>{sel.sameAs.length > 0 && <span className="sa-muted">same bytes as {sel.sameAs.slice(0, 4).join(', ')}</span>}<span className="sa-gap" />{onLoad && <button type="button" className="sa-btn sm" onClick={() => onLoad(sel.config)} title="Open this configuration in the bit-field extraction tool">Send to bit-field extraction</button>}</div>
              <BytesResult bytes={sel.data} name={`${name}_${sel.title.replace(/[^a-z0-9]+/gi, '_')}`} note={`first ${sel.data.length} bytes`} />
            </div>
          )}
        </>
      )}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// (2) Known embedding formats
// ---------------------------------------------------------------------------
import { toolInfo, cfgLabel } from '../lib/stegformats/toolLabels.js';
const CONF = { certain: 'detected', likely: 'possible', possible: 'inconclusive' };
const CONF_TEXT = { certain: 'header verified', likely: 'header without verification', possible: 'weak size tag' };

export function KnownToolsCard({ px, img, bytes, name }) {
  const tool = useTool();
  const { list } = usePasswords();
  const [found, setFound] = useState(null);
  const [open, setOpen] = useState(null);
  const [attack, setAttack] = useState(null); // { key, running, done, total, result }
  const signal = useRef({ aborted: false });
  const [own, setOwn] = useState(null);
  const [showWeak, setShowWeak] = useState(false);
  const run = () => tool.run(async (p) => {
    p(0, 2, "Checking this tool's own Embed formats");
    try { const rgba = px.toRGBA(img); setOwn(await workerCall(['stegformats/ownReport.js'], ['ownImageExtractAll', 'ownImageExtract'], [{ width: img.width, height: img.height, data: rgba }, list])); } catch (e) { setOwn(null); }
    p(1, 2, 'Checking known embedding formats'); await new Promise((r) => setTimeout(r, 0));
    setFound(px.detectTools(img, bytes, { allGenerators: true }));
  });
  useEffect(() => { run(); return () => { signal.current.aborted = true; }; }, [img]); // eslint-disable-line react-hooks/exhaustive-deps
  const tryPasswords = async (key, atk) => {
    signal.current = { aborted: false };
    setAttack({ key, running: true, done: 0, total: list.length });
    try {
      const r = await px.toolPasswordAttack(img, atk, list, { onProgress: (q) => setAttack((s) => ({ ...s, ...q })), signal: signal.current });
      setAttack({ key, running: false, result: r });
    } catch (e) { setAttack({ key, running: false, error: e.message }); }
  };
  return (
    <ToolCard title="Known embedding formats" tool={tool}
      actions={<button type="button" className="sa-btn" onClick={run} disabled={tool.busy}><Play size={13} /> Re-check</button>}>
      {own && own.found.map((f, i) => (
        <div key={`own${i}`} className="sa-vcard">
          <div className="sa-vcard-head"><h5>This tool's {f.technique.replace(/_/g, ' ')} format</h5><Verdict level="detected">payload verified</Verdict></div>
          <p className="sa-vline">{f.password ? `password "${f.password}" - ` : ''}{f.preview}</p>
          <BytesResult bytes={f.data} name={`${name}_own_${f.technique}`} />
        </div>
      ))}
      {found && !found.filter((f) => f.confidence !== 'possible').length && !(own && own.found.length) && <Verdict level="clean">No known header or signature</Verdict>}
      {found && found.some((f) => f.confidence === 'possible') && <button type="button" className="sa-btn sm" onClick={() => setShowWeak((v) => !v)}>{showWeak ? 'Hide' : 'Show'} {plural(found.filter((f) => f.confidence === 'possible').length, 'weak size-tag candidate')}</button>}
      {found && found.length > 0 && found.filter((f) => showWeak || f.confidence !== 'possible').map((f, i) => {
        const info = toolInfo(f.tool);
        const key = `${i}`;
        return (
          <div key={key} className="sa-vcard">
            <div className="sa-vcard-head">
              <h5 title={info.title}>{info.label}</h5>
              <Verdict level={CONF[f.confidence] || 'inconclusive'}>{CONF_TEXT[f.confidence] || f.confidence}</Verdict>
            </div>
            <p className="sa-vline">{[f.length != null ? `${plural(f.length, 'byte')}` : '', f.filename ? `file "${f.filename}"` : '', f.note].filter(Boolean).join(' - ')}</p>
            {f.text && <p className="sa-vline sa-mono sa-wrap">{String(f.text).slice(0, 200)}</p>}
            <div className="sa-row">
              {f.data && <button type="button" className="sa-btn sm" onClick={() => setOpen(open === key ? null : key)}>{open === key ? 'Hide bytes' : 'Extract'}</button>}
              {info.attack && (attack && attack.key === key && attack.running
                ? <button type="button" className="sa-btn sm" onClick={() => { signal.current.aborted = true; }}><Square size={12} /> Cancel</button>
                : <button type="button" className="sa-btn sm" onClick={() => tryPasswords(key, info.attack)}><KeyRound size={13} /> Try passwords ({fmtInt(list.length)})</button>)}
            </div>
            {attack && attack.key === key && attack.running && <Progress busy progress={{ done: attack.done, total: attack.total, label: `Trying passwords ${fmtInt(attack.done)} / ${fmtInt(attack.total)}` }} />}
            {attack && attack.key === key && attack.error && <div className="sa-error">{attack.error}</div>}
            {attack && attack.key === key && attack.result && (attack.result.found.length
              ? (
                <>
                  <Verdict level="detected">Password: {attack.result.found[0].password === '' ? '(empty)' : attack.result.found[0].password}</Verdict>
                  {attack.result.found[0].result && attack.result.found[0].result.data && <BytesResult bytes={attack.result.found[0].result.data} name={`${name}_decrypted`} />}
                </>
              )
              : <p className="sa-muted">{attack.result.cancelled ? `Canceled after ${fmtInt(attack.result.done)}.` : `No password in the list (${fmtInt(attack.result.total)} tried). Add a wordlist with Passwords above.`}</p>)}
            {attack && attack.key === key && attack.result && attack.result.implausible && attack.result.implausible.length > 0 && (
              <details className="sa-details"><summary>{plural(attack.result.implausible.length, 'password')} gave padding-valid but implausible output (hidden)</summary>
                <DataTable maxHeight={160} columns={[{ key: 'password', label: 'Password', mono: true }, { key: 'why', label: 'Why rejected' }]} rows={attack.result.implausible} />
              </details>
            )}
            {open === key && f.data && <BytesResult bytes={f.data} name={`${name}_payload`} />}
          </div>
        );
      })}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// (3) Structure channels
// ---------------------------------------------------------------------------
function StreamRow({ label, bytes, name }) {
  const [open, setOpen] = useState(false);
  if (!bytes || !bytes.length) return null;
  return (
    <div className="sa-stream">
      <div className="sa-row"><span>{label}</span><span className="sa-muted">{plural(bytes.length, 'byte')}</span><span className="sa-gap" /><button type="button" className="sa-btn sm" onClick={() => setOpen((v) => !v)}>{open ? 'Hide' : 'Show bytes'}</button></div>
      {open && <BytesResult bytes={bytes} name={name} />}
    </div>
  );
}

const CRC_T = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; } return t; })();
const crc32 = (b, s0, e) => { let c = 0xffffffff; for (let i = s0; i < e; i++) c = CRC_T[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xffffffff) >>> 0; };
/** PNG with the IHDR width / height replaced and its CRC recomputed. */
function withDims(bytes, w, h) {
  const f = bytes.slice();
  const set = (o, v) => { f[o] = v >>> 24; f[o + 1] = (v >>> 16) & 255; f[o + 2] = (v >>> 8) & 255; f[o + 3] = v & 255; };
  set(16, w); set(20, h);
  const len = (f[8] << 24) | (f[9] << 16) | (f[10] << 8) | f[11];
  set(16 + len, crc32(f, 12, 16 + len));
  return f;
}

function PngChannels({ px, img, bytes, name, show }) {
  const a = useMemo(() => px.pngDataAnomalies(img), [px, img]);
  const fb = useMemo(() => { try { return px.filterByteChannel(img); } catch (e) { return null; } }, [px, img]);
  const tool = useTool();
  const [rep, setRep] = useState(null);
  const repair = () => tool.run(async (p) => { p(0, 1, 'Checking IHDR against CRC and data length'); await new Promise((r) => setTimeout(r, 0)); setRep(px.ihdrRepair(bytes, { maxDim: 8192 })); });
  useEffect(() => { repair(); }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  const preview = (fixed, label) => { try { const im = px.decodeImageBytes(fixed); show(asImage(px.toRGBA(im), im.width, im.height), label); } catch (e) { /* not decodable */ } };
  const ihdrBad = rep && (!rep.crcOk || (rep.best && (rep.best.width !== rep.declared.width || rep.best.height !== rep.declared.height)));
  // A size the pixel data fits better than the declared one (even when the IHDR CRC was recomputed).
  const better = rep && rep.candidates.find((c) => c.filterBytesValid && (c.width !== rep.declared.width || c.height !== rep.declared.height));
  return (
    <>
      <ToolCard title="PNG data channels">
        <div className="sa-detect-line">
          {a.idatTail && a.idatTail.length ? <Verdict level="detected">{plural(a.idatTail.length, 'byte')} after the zlib stream</Verdict> : <Verdict level="clean">No data after the zlib stream</Verdict>}
          {a.extraInflated && a.extraInflated.length ? <Verdict level="detected">{fmtInt(a.extraInflated.length)} extra inflated bytes</Verdict> : <Verdict level="clean">Inflated size matches</Verdict>}
          {a.badCrc.length > 0 && <Verdict level="possible">Bad CRC: {a.badCrc.join(', ')}</Verdict>}
          {a.inflateError && <Verdict level="possible">Inflate: {a.inflateError}</Verdict>}
        </div>
        <StreamRow label="Bytes after the zlib stream (inside IDAT)" bytes={a.idatTail} name={`${name}_idat_tail`} />
        <StreamRow label="Inflated bytes beyond the image size" bytes={a.extraInflated} name={`${name}_extra_inflated`} />
        {fb && (
          <>
            <h5 className="sa-h5">Filter-type byte of each row</h5>
            <p className="sa-vline sa-mono">{Object.entries(fb.histogram).map(([k, v]) => `${k} ${v}`).join(' - ')}</p>
            {fb.interpretations.map((it) => <StreamRow key={it.name} label={`${it.name} (score ${it.score})`} bytes={it.bytes} name={`${name}_filter_${it.name.replace(/\W+/g, '_')}`} />)}
          </>
        )}
      </ToolCard>
      <ToolCard title="IHDR dimensions" tool={tool}>
        {rep && (
          <>
            <div className="sa-detect-line">
              <span className="sa-mono">declared {rep.declared.width} x {rep.declared.height}</span>
              {rep.crcOk ? <Verdict level="clean">CRC matches</Verdict> : <Verdict level="possible">CRC does not match</Verdict>}
              {ihdrBad && rep.best && <Verdict level="possible">likely {rep.best.width} x {rep.best.height}</Verdict>}
              {!ihdrBad && better && <Verdict level="possible">pixel data fits {better.width} x {better.height}</Verdict>}
            </div>
            {rep.candidates.length > 0 && (
              <DataTable maxHeight={200}
                columns={[
                  { key: 'wh', label: 'Size', mono: true, render: (c) => `${c.width} x ${c.height}` },
                  { key: 'crc', label: 'CRC', render: (c) => (c.crcMatch ? 'matches' : '-') },
                  { key: 'f', label: 'Row filters', render: (c) => (c.filterBytesValid == null ? '-' : c.filterBytesValid ? 'valid' : 'invalid') },
                  { key: 'source', label: 'Found by' },
                  { key: 'act', label: '', render: (c) => (c.width === rep.declared.width && c.height === rep.declared.height ? <span className="sa-muted">declared</span> : (
                    <span className="sa-row">
                      <button type="button" className="sa-btn sm" onClick={() => preview(withDims(bytes, c.width, c.height), `Repaired ${c.width} x ${c.height}`)}>Preview</button>
                      <button type="button" className="sa-btn sm" onClick={() => { const u = URL.createObjectURL(new Blob([withDims(bytes, c.width, c.height)], { type: 'image/png' })); const l = document.createElement('a'); l.href = u; l.download = `${name}_${c.width}x${c.height}.png`; l.click(); setTimeout(() => URL.revokeObjectURL(u), 2000); }}>Download</button>
                    </span>
                  )) },
                ]}
                rows={rep.candidates.slice(0, 20)} />
            )}
            {rep.fixed && (
              <div className="sa-row sa-mt">
                <button type="button" className="sa-btn primary" onClick={() => preview(rep.fixed, `Repaired ${rep.best.width} x ${rep.best.height}`)}>Preview repaired image</button>
                <button type="button" className="sa-btn" onClick={() => { const u = URL.createObjectURL(new Blob([rep.fixed], { type: 'image/png' })); const l = document.createElement('a'); l.href = u; l.download = `${name}_repaired.png`; l.click(); setTimeout(() => URL.revokeObjectURL(u), 2000); }}>Download repaired PNG</button>
              </div>
            )}
          </>
        )}
      </ToolCard>
    </>
  );
}

function AlphaAnd16({ px, img, name, show }) {
  const t = useMemo(() => (img.hasAlpha ? px.transparentRgb(img) : null), [px, img]);
  const l = useMemo(() => (img.bitDepth === 16 ? px.lowBytes16(img) : null), [px, img]);
  if (!t && !l) return null;
  return (
    <ToolCard title={t && l ? 'Transparent pixels and 16-bit low bytes' : t ? 'Transparent pixels' : '16-bit low bytes'}>
      {t && (
        <>
          <div className="sa-detect-line">
            <span>{fmtInt(t.transparent)} fully transparent pixels</span>
            {t.suspicious ? <Verdict level="detected">{fmtInt(t.withNonZeroRgb)} hold color data ({t.distinctColours} colors)</Verdict> : <Verdict level="clean">No color data under alpha 0</Verdict>}
            <span className="sa-gap" />
            <button type="button" className="sa-btn sm" onClick={() => show(asImage(t.opaqueRgba, t.width, t.height), 'Alpha removed (hidden RGB visible)')}>Preview without alpha</button>
          </div>
          <StreamRow label="RGB of transparent pixels" bytes={t.rgbStream} name={`${name}_transparent_rgb`} />
          <StreamRow label="LSB of those bytes, MSB first" bytes={t.lsbStream} name={`${name}_transparent_lsb`} />
        </>
      )}
      {l && !l.error && (
        <>
          <div className="sa-detect-line">
            {l.lowEqualsHigh > 0.98 ? <Verdict level="clean">Low bytes repeat the high bytes (8-bit source)</Verdict> : <Verdict level="possible">Low bytes differ from high bytes in {pct(1 - l.lowEqualsHigh)}</Verdict>}
            <span className="sa-gap" />
            <button type="button" className="sa-btn sm" onClick={() => show(asImage(l.lowRgba, l.width, l.height), '16-bit low bytes as an image')}>Show low bytes</button>
          </div>
          <StreamRow label="Low bytes as a stream" bytes={l.lowStream} name={`${name}_low_bytes`} />
          <StreamRow label="LSB of the low bytes" bytes={l.lsbStream} name={`${name}_low_lsb`} />
        </>
      )}
    </ToolCard>
  );
}

function GifChannels({ px, img, name }) {
  const g = useMemo(() => px.gifReport(img), [px, img]);
  const [pw, setPw] = useState('');
  const [perm, setPerm] = useState(null);
  return (
    <ToolCard title={`GIF - ${g.frames.length} frame(s), ${g.globalPalette} global colors`}>
      {g.notes.length > 0 && <div className="sa-detect-line">{g.notes.map((n) => <Verdict key={n} level="possible">{n}</Verdict>)}</div>}
      <DataTable maxHeight={220}
        columns={[
          { key: 'index', label: '#', mono: true },
          { key: 'rect', label: 'Rectangle', mono: true, render: (f) => `${f.width} x ${f.height} at ${f.left},${f.top}` },
          { key: 'delay', label: 'Delay', mono: true, align: 'right', render: (f) => (f.delay == null ? '-' : f.delay) },
          { key: 'disposal', label: 'Disposal', mono: true },
          { key: 'localPalette', label: 'Local colors', mono: true },
          { key: 'lzw', label: 'LZW', render: (f) => `${fmtInt(f.lzwBytes)} B${f.endCodeSeen ? '' : ', no end code'}` },
        ]}
        rows={g.frames} />
      {g.channels.map((c) => <StreamRow key={c.name} label={`${c.name} (score ${c.score})`} bytes={c.bytes} name={`${name}_${c.name.replace(/\W+/g, '_')}`} />)}
      {g.extensions.filter((e) => e.length).map((e, i) => <StreamRow key={i} label={`${e.kind}${e.identifier ? ` "${e.identifier}"` : ''} at ${e.offset}`} bytes={e.data} name={`${name}_ext_${i}`} />)}
      <h5 className="sa-h5" title="Global palette order as data">gifshuffle - global palette order as data</h5>
      <div className="sa-row">
        <input className="sa-input sm" type="text" spellCheck={false} autoComplete="off" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="password (optional)" />
        <button type="button" className="sa-btn" onClick={() => { try { setPerm(px.gifPermutationDecode(img, { password: pw || null })); } catch (e) { setPerm({ error: e.message }); } }}>Decode palette order</button>
      </div>
      {perm && (perm.error && !perm.bytes ? <p className="sa-muted">{perm.error}</p> : (
        <>
          <p className="sa-vline">{perm.uniqueColours} unique colors, {perm.messageBits} message bits of {perm.capacityBits} possible{perm.error ? ` - ${perm.error}` : ''}</p>
          {perm.bytes && perm.bytes.length > 0 && <BytesResult bytes={perm.bytes} name={`${name}_palette_order`} />}
        </>
      ))}
    </ToolCard>
  );
}

function BmpChannels({ px, img, bytes, name }) {
  const r = useMemo(() => px.bmpStructure(img, bytes), [px, img, bytes]);
  return (
    <ToolCard title={`BMP - ${r.bitCount}-bit, compression ${r.compression}`}>
      <div className="sa-detect-line">{r.notes.length ? r.notes.map((n) => <Verdict key={n} level="possible">{n}</Verdict>) : <Verdict level="clean">No unused areas carry data</Verdict>}</div>
      <StreamRow label={r.gap ? `Gap before the pixel array at ${r.gap.offset}` : ''} bytes={r.gap && r.gap.data} name={`${name}_bmp_gap`} />
      <StreamRow label={`Row padding (${r.paddingBytesPerRow || 0} bytes per row)`} bytes={r.paddingStream} name={`${name}_bmp_padding`} />
      <StreamRow label="Unused low bits of the last pixel byte" bytes={r.unusedBitsStream} name={`${name}_bmp_unused_bits`} />
      <StreamRow label="Fourth byte of 32-bit pixels" bytes={r.fourthByteStream} name={`${name}_bmp_fourth_byte`} />
      <StreamRow label="Palette reserved bytes" bytes={r.paletteReserved} name={`${name}_bmp_palette_reserved`} />
      <StreamRow label="After the pixel array" bytes={r.trailing} name={`${name}_bmp_trailing`} />
    </ToolCard>
  );
}

function TiffChannels({ px, bytes, name }) {
  const t = useMemo(() => { try { return px.tiffUnreferenced(bytes); } catch (e) { return { error: e.message }; } }, [px, bytes]);
  if (t.error) return null;
  return (
    <ToolCard title={`TIFF - ${t.ifds} IFD(s), ${t.regions} referenced region(s)`}>
      <div className="sa-detect-line">{t.gaps.length ? <Verdict level="detected">{t.gaps.length} unreferenced region(s)</Verdict> : <Verdict level="clean">Every byte is referenced</Verdict>}{t.warnings.map((w) => <Verdict key={w} level="possible">{w}</Verdict>)}</div>
      {t.gaps.map((g, i) => <StreamRow key={i} label={`Unreferenced bytes at ${g.offset}`} bytes={g.data || bytes.subarray(g.offset, g.offset + g.length)} name={`${name}_tiff_gap_${i}`} />)}
    </ToolCard>
  );
}

export function PixelStructureCards({ px, img, bytes, name, show }) {
  if (!px || !img) return null;
  return (
    <>
      {img.format === 'png' && <PngChannels px={px} img={img} bytes={bytes} name={name} show={show} />}
      <AlphaAnd16 px={px} img={img} name={name} show={show} />
      {img.format === 'gif' && <GifChannels px={px} img={img} name={name} />}
      {img.format === 'bmp' && <BmpChannels px={px} img={img} bytes={bytes} name={name} />}
      {img.format === 'tiff' && <TiffChannels px={px} bytes={bytes} name={name} />}
    </>
  );
}

// ---------------------------------------------------------------------------
// (4) Detectors and heat maps
// ---------------------------------------------------------------------------
export function PixelDetectCards({ px, img, show }) {
  const tool = useTool();
  const [r, setR] = useState(null);
  const [block, setBlock] = useState(8);
  useEffect(() => {
    tool.run(async (p) => {
      p(0, 3, 'Fusion estimate'); await new Promise((x) => setTimeout(x, 0));
      const f = px.fusionDetect(img, { threshold: px.THRESHOLDS.fusionCalibrated });
      p(1, 3, 'WS estimate'); await new Promise((x) => setTimeout(x, 0));
      const w = px.wsDetect(img);
      p(2, 3, '+-1 indicator'); await new Promise((x) => setTimeout(x, 0));
      const m = px.lsbmDetect(img);
      setR({ f, w, m });
    });
  }, [img]); // eslint-disable-line react-hooks/exhaustive-deps
  const T = px.THRESHOLDS;
  return (
    <ToolCard title="Payload estimates and LSB maps" tool={tool}
      actions={(
        <>
          <Seg small value={block} onChange={setBlock} options={[4, 8, 16, 32].map((b) => ({ value: b, label: `${b}px` }))} />
          <button type="button" className="sa-btn" title="Per-block mean of the LSBs: grey = random-looking, green/purple = biased" onClick={() => { const m = px.lsbBlockMap(img, block); show(asImage(m.rgba, img.width, img.height), `LSB block map (${block}px)`); }}>LSB block map</button>
          <button type="button" className="sa-btn" title="Sum of the lowest bit of R, G and B" onClick={() => show(asImage(px.lsbSumMap(img, 1), img.width, img.height), 'LSB sum map')}>LSB sum map</button>
          <button type="button" className="sa-btn" title="Sum of the two lowest bits of R, G and B" onClick={() => show(asImage(px.lsbSumMap(img, 2), img.width, img.height), '2-bit sum map')}>2-bit map</button>
        </>
      )}>
      {r && (
        <div className="sa-verdicts">
          <div className="sa-vcard">
            <div className="sa-vcard-head"><h5 title={`Mean of primary sets, sample pairs, chi-square and RS; threshold ${T.fusionCalibrated} (5.1% of clean photos above)`}>Fusion</h5>
              <Verdict level={r.f.fusion > T.fusionCalibrated ? 'possible' : r.f.fusion > T.fusion ? 'inconclusive' : 'clean'}>{r.f.fusion > T.fusionCalibrated ? 'Above threshold' : r.f.fusion > T.fusion ? 'Borderline' : 'Below threshold'}</Verdict></div>
            <div className="sa-big">{pct(r.f.fusion)}<small> estimated rate - about {plural(r.f.estimatedBytes, 'byte')}</small></div>
            <p className="sa-vline sa-mono">PS {num(r.f.primarySets)} - SP {num(r.f.samplePairs)} - chi2 {num(r.f.chiSquare)} - RS {num(r.f.rs)}</p>
          </div>
          <div className="sa-vcard">
            <div className="sa-vcard-head"><h5 title={`Weighted-stego estimate; threshold ${T.ws} (1.4% of clean photos above)`}>WS</h5>
              <Verdict level={r.w.mean > T.ws ? 'possible' : 'clean'}>{r.w.mean > T.ws ? 'Above threshold' : 'Below threshold'}</Verdict></div>
            <div className="sa-big">{pct(r.w.mean)}<small> estimated rate</small></div>
            <p className="sa-vline sa-mono">R {num(r.w.r)} - G {num(r.w.g)} - B {num(r.w.b)}</p>
          </div>
          <div className="sa-vcard">
            <div className="sa-vcard-head"><h5 title="Histogram characteristic function, calibrated by downsampling; a weak indicator">+-1 embedding (weak)</h5>
              <Verdict level={r.m.meanRatio < T.lsbmRatio ? 'inconclusive' : 'clean'}>{r.m.meanRatio < T.lsbmRatio ? 'Weak hint' : 'No hint'}</Verdict></div>
            <div className="sa-big">{num(r.m.meanRatio)}<small> ratio (lower = more likely, cut {T.lsbmRatio})</small></div>
          </div>
        </div>
      )}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// (5) Piet
// ---------------------------------------------------------------------------
export function usePiet(px, img) {
  return useMemo(() => { if (!px || !img) return null; try { return px.pietAnalyse(img); } catch (e) { return null; } }, [px, img]);
}

export function PietCard({ px, img, analysis }) {
  const [input, setInput] = useState('');
  const [steps, setSteps] = useState(100000);
  const [trace, setTrace] = useState(false);
  const [res, setRes] = useState(null);
  const tool = useTool();
  const run = () => tool.run(async (p) => { p(0, 1, 'Running the program'); await new Promise((r) => setTimeout(r, 0)); setRes(px.pietRun(img, { input, maxSteps: +steps || 100000, trace })); });
  return (
    <ToolCard title={`Piet program - ${analysis.gridWidth} x ${analysis.gridHeight} codels of ${analysis.codelSize}px, ${analysis.coloursUsed} colours`} tool={tool}
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Run</button>}>
      <div className="sa-spec-controls">
        <label className="sa-ctl"><span>Input</span><input className="sa-input" value={input} onChange={(e) => setInput(e.target.value)} placeholder="stdin" /></label>
        <label className="sa-ctl"><span>Step limit</span><input className="sa-input sm" type="number" min="1" value={steps} onChange={(e) => setSteps(e.target.value)} /></label>
        <label className="sa-ctl"><span>Trace</span><span className="sa-row"><input type="checkbox" checked={trace} onChange={(e) => setTrace(e.target.checked)} /> record steps</span></label>
      </div>
      {res && (
        <>
          <p className="sa-vline">{fmtInt(res.steps)} steps - {res.terminated}{res.stack && res.stack.length ? ` - stack [${res.stack.slice(-12).join(', ')}]` : ''}</p>
          <TextResult text={res.output} filename="piet_output.txt" rows={4} label="Output" />
          {res.trace && res.trace.length > 0 && <TextResult text={res.trace.slice(0, 5000).map((t) => (typeof t === 'string' ? t : JSON.stringify(t))).join('\n')} filename="piet_trace.txt" rows={8} label={`Trace (${fmtInt(res.trace.length)} steps)`} />}
        </>
      )}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// (6) Text decoders
// ---------------------------------------------------------------------------
function bytesOrText(r) { return r.text != null ? r.text : r.bytes ? Array.from(r.bytes.subarray(0, 200), (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('') : ''; }

export function TextDecodersCards({ text, name }) {
  const px = usePx();
  const [pw, setPw] = useState('');
  const [nonce, setNonce] = useState(0);
  const out = useMemo(() => {
    if (!px) return null;
    const t = String(text);
    const safe = (f) => { try { return f(); } catch (e) { return { error: e.message }; } };
    return {
      cloak: safe(() => px.stegcloakReveal(t, pw || null)),
      zw: safe(() => px.zeroWidthBrute(t, { top: 20 })),
      snow: safe(() => px.snowDecode(t, { password: pw || null })),
      bacon: safe(() => px.baconSweep(t)),
      acro: safe(() => px.acrosticSweep(t)),
      ws: safe(() => px.whitespaceChannels(t)),
      homo: safe(() => px.homoglyphChannel(t)),
      html: /<[a-z!][^>]*>/i.test(t) ? safe(() => px.htmlHiddenText(t)) : null,
    };
  }, [px, text, nonce]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!px || !out) return null;
  const list = (rows, cols, key) => (Array.isArray(rows) && rows.length ? <DataTable maxHeight={240} columns={cols} rows={rows.slice(0, 30).map((r, i) => ({ ...r, _k: `${key}${i}` }))} /> : <p className="sa-muted">Nothing found.</p>);
  const scoreCol = { key: 'score', label: 'Score', mono: true, align: 'right' };
  const textCol = { key: 'text', label: 'Decoded', render: (r) => <span className="sa-mono sa-wrap">{bytesOrText(r).slice(0, 200)}</span> };
  return (
    <div className="sa-stack">
      <ToolCard title="Password for text decoders"
        actions={<button type="button" className="sa-btn" onClick={() => setNonce((n) => n + 1)}>Decode again</button>}>
        <input className="sa-input" type="text" spellCheck={false} autoComplete="off" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="optional - used by StegCloak and SNOW (encrypted)" />
      </ToolCard>
      <ToolCard title="StegCloak - zero-width, encrypted container">
        {out.cloak.error ? <p className="sa-muted" title="Format written by StegCloak">{out.cloak.error}</p> : <><Verdict level="detected">{out.cloak.encrypted ? 'Decrypted' : 'Decoded'}{out.cloak.integrity ? `, HMAC ${out.cloak.hmacOk ? 'ok' : 'failed'}` : ''}</Verdict><TextResult text={out.cloak.text} filename={`${name}_zw_container.txt`} rows={3} /></>}
      </ToolCard>
      <ToolCard title={`Zero-width symbols - brute force${out.zw.total ? ` (${fmtInt(out.zw.total)} symbols)` : ''}`}>
        {out.zw.error ? <p className="sa-muted">{out.zw.error}</p> : (
          <>
            {out.zw.symbolsFound && out.zw.symbolsFound.length > 0 && <p className="sa-vline sa-mono">{out.zw.symbolsFound.map((s) => `${s.codePoint} x${s.count}`).join(' - ')}</p>}
            {list(out.zw.results, [scoreCol, { key: 'alphabet', label: 'Alphabet', mono: true, render: (r) => `${(r.alphabet || []).join(' ')}${r.separator ? ` / sep ${r.separator}` : ''}` }, { key: 'order', label: 'Encoding', render: (r) => `base ${r.base}, ${r.order || ''}` }, textCol], 'zw')}
          </>
        )}
      </ToolCard>
      <ToolCard title="SNOW - trailing whitespace, 3-bit groups">
        {out.snow.error ? <p className="sa-muted" title="Format written by SNOW">{out.snow.error}</p> : list(out.snow.candidates, [scoreCol, { key: 'c', label: 'Compressed', render: (r) => (r.compressed ? 'yes' : 'no') }, textCol], 'snow')}
      </ToolCard>
      <ToolCard title="Whitespace channels">
        {list(out.ws.error ? [] : out.ws, [scoreCol, { key: 'channel', label: 'Channel' }, { key: 'order', label: 'Bit order' }, { key: 'bits', label: 'Bits', mono: true, align: 'right' }, textCol], 'ws')}
      </ToolCard>
      <ToolCard title="Bacon cipher">
        {list(out.bacon.error ? [] : out.bacon, [scoreCol, { key: 'carrier', label: 'Carrier' }, { key: 'variant', label: 'Alphabet', render: (r) => `${r.variant} letters` }, { key: 'mapping', label: 'Mapping' }, { key: 'text', label: 'Decoded', render: (r) => <span className="sa-mono sa-wrap">{r.text.slice(0, 120)}</span> }], 'bacon')}
      </ToolCard>
      <ToolCard title="Acrostics and null ciphers">
        {list(out.acro.error ? [] : out.acro, [scoreCol, { key: 'unit', label: 'Unit' }, { key: 'position', label: 'Position', render: (r) => String(r.position).replace(/\b(\d+)th\b/, (m, n) => `${n}${(n % 100 >= 11 && n % 100 <= 13) ? 'th' : ({ 1: 'st', 2: 'nd', 3: 'rd' })[n % 10] || 'th'}`) }, { key: 'text', label: 'Text', render: (r) => <span className="sa-mono sa-wrap">{r.text.slice(0, 120)}</span> }], 'acro')}
      </ToolCard>
      <ToolCard title={`Homoglyph substitutions${out.homo.substitutions ? ` - ${out.homo.substitutions.length} found` : ''}`}>
        {out.homo.error ? <p className="sa-muted">{out.homo.error}</p> : list(out.homo.candidates, [scoreCol, { key: 'name', label: 'Reading', render: (r) => r.name || r.mode || r.order || '' }, textCol], 'homo')}
      </ToolCard>
      {out.html && (
        <ToolCard title="Hidden HTML / CSS text">
          {out.html.error ? <p className="sa-muted">{out.html.error}</p> : list(out.html.candidates, [{ key: 'reason', label: 'Where' }, { key: 'offset', label: 'Offset', mono: true, align: 'right' }, { key: 'text', label: 'Text', render: (r) => <span className="sa-wrap">{String(r.text).slice(0, 200)}</span> }], 'html')}
        </ToolCard>
      )}
    </div>
  );
}
