/**
 * Views over the stegaudio library (loaded lazily; panels render nothing when
 * it is missing): Signals (DTMF, Morse, modems, PSK31), SSTV, exact-sample LSB
 * scan, transforms and carrier demodulation with "analyse this", MIDI and
 * tracker workspaces, MP3 side-info bit channels.
 */

import React, { useEffect, useMemo, useState } from 'react';
import { Play, Download, RotateCcw } from 'lucide-react';
import StegoImageViewer from './StegoImageViewer.jsx';
import {
  useTool, ToolCard, Seg, Verdict, DataTable, BytesResult, TextResult, TabbedWorkspace, fmtInt,
} from './StegoShared.jsx';
import { RawBytesTools } from './StegoStructurePanel.jsx';
import { workerCall, plural } from './StegoReport.jsx';

const AU = import.meta.glob('../lib/stegaudio/index.js');
let auPromise = null;
export function useAu() {
  const [au, setAu] = useState(null);
  useEffect(() => {
    let alive = true;
    const l = AU['../lib/stegaudio/index.js'];
    if (!l) return undefined;
    if (!auPromise) auPromise = l().catch(() => null);
    auPromise.then((m) => { if (alive) setAu(m); });
    return () => { alive = false; };
  }, []);
  return au;
}

const tick = () => new Promise((r) => setTimeout(r, 0));
const fmtS = (s) => (Number.isFinite(s) ? `${s.toFixed(2)} s` : '-');
const progressOpt = (p, label) => ({ onProgress: (f) => { try { p(Math.round(f * 100), 100, label); } catch (e) { /* ignore */ } } });

function AudioPlayer({ wavBytes }) {
  const [url, setUrl] = useState(null);
  useEffect(() => { const u = URL.createObjectURL(new Blob([wavBytes], { type: 'audio/wav' })); setUrl(u); return () => URL.revokeObjectURL(u); }, [wavBytes]);
  return url ? <audio className="sa-audio" src={url} controls preload="metadata" /> : null;
}
function downloadBytes(bytes, name, type = 'application/octet-stream') {
  const u = URL.createObjectURL(new Blob([bytes], { type })); const a = document.createElement('a'); a.href = u; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(u), 2000);
}

// ---------------------------------------------------------------------------
// Signals: DTMF, Morse, modems, PSK31
// ---------------------------------------------------------------------------
export function SignalsTab({ au, pcm, rate, label, name }) {
  const tool = useTool();
  const [r, setR] = useState(null);
  useEffect(() => {
    if (!au || !pcm) return;
    setR(null);
    // All detectors run in a worker: long recordings never block the page.
    tool.run(async (p) => { p(0, 1, 'Detecting DTMF, Morse, modem and PSK31 signals'); setR(await workerCall(['stegformats/signalsReport.js'], ['signalsScan'], [pcm, rate])); });
  }, [au, pcm]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!au) return null;
  const dtmfOk = r && r.dtmfCheck && r.dtmfCheck.ok;
  const fskOk = r && r.fsk;
  const fskTones = r && r.fskDetect && r.fskDetect.kind === 'fsk';
  return (
    <div className="sa-stack">
      <ToolCard title={`Detected signals - ${label}`} tool={tool}>
        {r && (
          <div className="sa-verdicts">
            <div className="sa-vcard">
              <div className="sa-vcard-head"><h5>DTMF</h5>{dtmfOk ? <Verdict level="detected">{plural(r.dtmf.tones.length, 'tone')}</Verdict> : <Verdict level="clean">None</Verdict>}</div>
              {dtmfOk ? <div className="sa-headline">{r.dtmf.digits}</div> : <p className="sa-muted">{r.dtmfCheck ? r.dtmfCheck.why : 'No keypad tones.'}</p>}
            </div>
            <div className="sa-vcard">
              <div className="sa-vcard-head"><h5>Morse</h5>{r.morseOk ? <Verdict level={r.morseVerified ? 'detected' : 'possible'}>{r.morse.wpm} WPM, {Math.round(r.morse.tone)} Hz</Verdict> : <Verdict level="clean">None</Verdict>}</div>
              {r.morseOk ? <div className="sa-headline">{r.morse.text}</div> : <p className="sa-muted">No Morse.</p>}
            </div>
            <div className="sa-vcard">
              <div className="sa-vcard-head"><h5>Modem (FSK / AFSK)</h5>{fskOk ? <Verdict level="detected">{Math.round(r.fskDetect.mark)} / {Math.round(r.fskDetect.space)} Hz, {r.fskDetect.baud.toFixed(1)} baud</Verdict> : <Verdict level="clean">None</Verdict>}</div>
              {fskOk ? <><p className="sa-vline">{(r.fsk.params && r.fsk.params.name) || r.fsk.used} - {r.fsk.why}</p><div className="sa-headline sa-wrap">{(r.fsk.text || ax25Text(r.fsk.ax25) || (r.fsk.callerId ? JSON.stringify(r.fsk.callerId) : '')).slice(0, 300)}</div></>
                : <p className="sa-muted">{fskTones ? `No modem signal: ${r.fskWhy}.` : 'No modem signal.'}</p>}
            </div>
            <div className="sa-vcard">
              <div className="sa-vcard-head"><h5>PSK31</h5>{r.pskOk ? <Verdict level="detected">carrier {Math.round(r.psk.carrier)} Hz</Verdict> : <Verdict level="clean">None</Verdict>}</div>
              {r.pskOk ? <div className="sa-headline sa-wrap">{r.psk.text.slice(0, 200)}</div> : <p className="sa-muted">No PSK31 text.</p>}
            </div>
          </div>
        )}
      </ToolCard>
      {r && Array.isArray(r.timeline) && r.timeline.length > 0 && (
        <ToolCard title="Activity timeline">
          <div className="sa-activity">
            {r.timeline.map((g, i) => {
              const dur = pcm.length / rate;
              return <span key={i} className={`sa-act ${String(g.kind).toLowerCase().replace(/\W+/g, '')}`} title={`${fmtS(g.start)} - ${fmtS(g.end)}: ${g.kind}${g.detail ? ` - ${g.detail}` : ''}`} style={{ left: `${(g.start / dur) * 100}%`, width: `${Math.max(0.4, ((g.end - g.start) / dur) * 100)}%` }}>{(g.end - g.start) / dur > 0.12 ? g.kind : ''}</span>;
            })}
          </div>
          <DataTable maxHeight={200} columns={[{ key: 'start', label: 'From', mono: true, render: (g) => fmtS(g.start) }, { key: 'end', label: 'To', mono: true, render: (g) => fmtS(g.end) }, { key: 'kind', label: 'Activity' }, { key: 'detail', label: 'Detail', render: (g) => <span className="sa-wrap">{g.detail}</span> }]} rows={r.timeline} />
        </ToolCard>
      )}
      {r && dtmfOk && (
        <ToolCard title="DTMF timeline">
          <div className="sa-timeline">{r.dtmf.tones.map((t, i) => <span key={i} className="sa-tl-key" title={`${fmtS(t.start)} - ${fmtS(t.end)}, ${t.low} + ${t.high} Hz`} style={{ left: `clamp(0.6rem, ${(t.start / (pcm.length / rate)) * 100}%, calc(100% - 0.6rem))` }}>{t.key}</span>)}</div>
          <DataTable maxHeight={220} columns={[{ key: 'key', label: 'Key', mono: true }, { key: 'start', label: 'Start', mono: true, render: (t) => fmtS(t.start) }, { key: 'duration', label: 'Length', mono: true, render: (t) => `${Math.round(t.duration * 1000)} ms` }, { key: 'f', label: 'Tones', mono: true, render: (t) => `${t.low} + ${t.high} Hz` }, { key: 'twistDb', label: 'Twist', mono: true, render: (t) => `${(+t.twistDb).toFixed(1)} dB` }]} rows={r.dtmf.tones} />
        </ToolCard>
      )}
      {r && r.fsk && r.fsk.frames && r.fsk.frames.length > 0 && (
        <ToolCard title="Modem frames">
          <GenericFrames frames={r.fsk.frames} />
          {r.fsk.bytes && r.fsk.bytes.length > 0 && <BytesResult bytes={r.fsk.bytes} name={`${name}_fsk`} />}
        </ToolCard>
      )}
      <ModemManual au={au} pcm={pcm} rate={rate} name={name} detected={r && r.fskDetect} />
    </div>
  );
}

/** "SRC-1 > DEST via PATH: info" lines for AX.25 frames. */
function ax25Text(frames) {
  if (!Array.isArray(frames) || !frames.length) return '';
  const call = (a) => (a ? `${a.call}${a.ssid ? `-${a.ssid}` : ''}` : '?');
  return frames.map((f) => {
    const ad = f.addresses || [];
    const info = f.infoText != null ? f.infoText : f.info != null ? (typeof f.info === 'string' ? f.info : Array.from(f.info, (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('')) : (f.text || '');
    return `${call(ad[1])} > ${call(ad[0])}${ad.length > 2 ? ` via ${ad.slice(2).map(call).join(',')}` : ''}: ${info}`;
  }).join('\n');
}

function GenericFrames({ frames }) {
  const keys = [...new Set(frames.slice(0, 30).flatMap((f) => Object.keys(f)))].filter((k) => !/bits|bytes|raw/.test(k)).slice(0, 6);
  return <DataTable maxHeight={240} columns={keys.map((k) => ({ key: k, label: k, render: (f) => <span className="sa-wrap">{typeof f[k] === 'object' ? JSON.stringify(f[k]).slice(0, 120) : String(f[k])}</span> }))} rows={frames.slice(0, 500)} />;
}

function ModemManual({ au, pcm, rate, name, detected }) {
  const presets = au.MODEM_PRESETS || {};
  const tool = useTool();
  const [preset, setPreset] = useState('');
  const [mark, setMark] = useState(1200);
  const [space, setSpace] = useState(2200);
  const [baud, setBaud] = useState(1200);
  const [dataBits, setDataBits] = useState(8);
  const [parity, setParity] = useState('none');
  const [stopBits, setStopBits] = useState(1);
  const [lsbFirst, setLsbFirst] = useState(true);
  const [invert, setInvert] = useState(false);
  const [res, setRes] = useState(null);
  useEffect(() => { if (detected && detected.kind === 'fsk') { setMark(Math.round(detected.mark)); setSpace(Math.round(detected.space)); setBaud(+detected.baud.toFixed(2)); } }, [detected]);
  const pick = (k) => { setPreset(k); const p = presets[k]; if (p) { setMark(p.mark); setSpace(p.space); setBaud(p.baud); if (p.dataBits) setDataBits(p.dataBits); if (p.parity) setParity(p.parity); if (p.stopBits) setStopBits(p.stopBits); } };
  const run = () => tool.run(async (p) => { await tick(); setRes(au.demodFsk(pcm, rate, { ...(preset ? { preset } : {}), mark: +mark, space: +space, baud: +baud, dataBits: +dataBits, parity, stopBits: +stopBits, msbFirst: !lsbFirst, invert, ...progressOpt(p, 'Demodulating') })); });
  return (
    <ToolCard title="Modem - manual" tool={tool} actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Demodulate</button>}>
      <div className="sa-spec-controls">
        <label className="sa-ctl"><span>Preset</span>
          <select className="sa-input" value={preset} onChange={(e) => pick(e.target.value)}>
            <option value="">Custom</option>
            {Object.entries(presets).map(([k, v]) => <option key={k} value={k}>{v.name || k}</option>)}
          </select>
        </label>
        <label className="sa-ctl"><span>Mark / space Hz</span><span className="sa-row"><input className="sa-input xs" type="number" value={mark} onChange={(e) => setMark(e.target.value)} /><input className="sa-input xs" type="number" value={space} onChange={(e) => setSpace(e.target.value)} /></span></label>
        <label className="sa-ctl"><span>Baud</span><input className="sa-input xs" type="number" value={baud} onChange={(e) => setBaud(e.target.value)} /></label>
        <label className="sa-ctl"><span>Framing</span><span className="sa-row">
          <select className="sa-input xs" value={dataBits} onChange={(e) => setDataBits(e.target.value)}>{[5, 7, 8].map((v) => <option key={v} value={v}>{v} data</option>)}</select>
          <select className="sa-input xs" value={parity} onChange={(e) => setParity(e.target.value)}>{['none', 'even', 'odd'].map((v) => <option key={v} value={v}>{v}</option>)}</select>
          <select className="sa-input xs" value={stopBits} onChange={(e) => setStopBits(e.target.value)}>{[1, 1.5, 2].map((v) => <option key={v} value={v}>{v} stop</option>)}</select>
        </span></label>
        <label className="sa-ctl"><span>Bits</span><span className="sa-row"><label className="sa-inline"><input type="checkbox" checked={lsbFirst} onChange={(e) => setLsbFirst(e.target.checked)} /> LSB first</label><label className="sa-inline"><input type="checkbox" checked={invert} onChange={(e) => setInvert(e.target.checked)} /> invert</label></span></label>
      </div>
      {res && (
        <>
          {res.warnings && res.warnings.length > 0 && <p className="sa-muted">{res.warnings.join('; ')}</p>}
          {res.text != null && <TextResult text={res.text} filename={`${name}_modem.txt`} rows={4} label="Decoded text" />}
          {res.frames && res.frames.length > 0 && <GenericFrames frames={res.frames} />}
          {res.bytes && res.bytes.length > 0 && <BytesResult bytes={res.bytes} name={`${name}_modem`} />}
        </>
      )}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// SSTV
// ---------------------------------------------------------------------------
export function SstvTab({ au, pcm, rate, label, name }) {
  const tool = useTool();
  const [mode, setMode] = useState('auto');
  const [slant, setSlant] = useState('');
  const [offset, setOffset] = useState(0);
  const [res, setRes] = useState(null);
  const [force, setForce] = useState(false);
  const run = (o = {}) => tool.run(async (p) => {
    p(0, 1, 'Decoding SSTV');
    const opts = { mode: o.mode || mode, offsetMs: +(o.offset ?? offset) || 0 };
    const sl = o.slant ?? slant;
    if (sl !== '' && sl != null) opts.slant = +sl / 1000;
    setForce(false);
    setRes(await workerCall(['stegformats/signalsReport.js'], ['sstvScan'], [pcm, rate, opts]));
  });
  useEffect(() => { if (au && pcm) run({ mode: 'auto' }); }, [au, pcm]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!au) return null;
  const img = res && res.ok && res.rgba ? { data: res.rgba instanceof Uint8ClampedArray ? res.rgba : new Uint8ClampedArray(res.rgba.buffer, res.rgba.byteOffset, res.rgba.length), width: res.width, height: res.height } : null;
  const modeName = res && (res.modeName || ((au.SSTV_MODES || []).find((m) => m.id === res.mode) || {}).name || res.mode);
  const show = res && res.ok && (res.plausible || force || mode !== 'auto');
  return (
    <ToolCard title={`SSTV - ${label}`} tool={tool}
      actions={<button type="button" className="sa-btn primary" onClick={() => run()} disabled={tool.busy}><Play size={13} /> Decode</button>}>
      <div className="sa-spec-controls">
        <label className="sa-ctl"><span>Mode</span>
          <select className="sa-input" value={mode} onChange={(e) => setMode(e.target.value)}>
            <option value="auto">Auto (VIS header)</option>
            {(au.SSTV_MODES || []).map((m) => <option key={m.id} value={m.id}>{m.name}</option>)}
          </select>
        </label>
        <label className="sa-ctl" title="Clock error in parts per thousand; empty = automatic"><span>Slant (per mille)</span><input className="sa-input xs" value={slant} onChange={(e) => setSlant(e.target.value)} placeholder="auto" /></label>
        <label className="sa-ctl"><span>Offset ms</span><input className="sa-input xs" type="number" value={offset} onChange={(e) => setOffset(e.target.value)} /></label>
      </div>
      {res && !res.ok && <p className="sa-muted">No SSTV signal{res.error ? ` (${res.error})` : ''}.</p>}
      {res && res.ok && !show && (
        <div className="sa-detect-line">
          <Verdict level="clean">No SSTV signal</Verdict>
          <span className="sa-muted">no VIS header and no regular line sync</span>
          <button type="button" className="sa-btn sm" onClick={() => setForce(true)}>Show the forced decode</button>
        </div>
      )}
      {show && (
        <>
          <div className="sa-detect-line">
            <Verdict level={res.plausible ? 'detected' : 'inconclusive'}>{modeName}{res.vis && res.vis.code != null ? ` (VIS ${res.vis.code})` : ''}</Verdict>
            <span className="sa-muted">{res.width} x {res.height}, {res.linesDecoded} lines from {fmtS(res.startTime)}, slant {((res.slant || 0) * 1000).toFixed(3)} per mille{res.modeSource ? `, mode from ${res.modeSource}` : ''}</span>
          </div>
          {res.warnings && res.warnings.length > 0 && <p className="sa-muted">{res.warnings.join('; ')}</p>}
          {img && <StegoImageViewer left={img} leftLabel="SSTV image" name={`${name}_sstv`} />}
        </>
      )}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// LSB scan on exact samples
// ---------------------------------------------------------------------------
export function LsbScanCard({ au, wavBytes, name }) {
  const tool = useTool();
  const [wav, setWav] = useState(null);
  const [rows, setRows] = useState(null);
  const [sel, setSel] = useState(null);
  const [bits, setBits] = useState(1);
  const [channels, setChannels] = useState('all');
  const [layout, setLayout] = useState('sample');
  const [groupOrder, setGroupOrder] = useState('msb');
  const [bitOrder, setBitOrder] = useState('msb');
  const [prefix, setPrefix] = useState('none');
  const [offset, setOffset] = useState(0);
  const [step, setStep] = useState(1);
  const [manual, setManual] = useState(null);
  useEffect(() => {
    if (!au || !wavBytes) return;
    tool.run(async (p) => {
      p(0, 1, 'Scanning LSB layouts'); await tick();
      const w = au.parseWav(wavBytes);
      if (!w.ok) throw new Error(w.error);
      w.bytes = wavBytes;
      setWav(w);
      setRows(w.sampleKind === 'int' || w.sampleKind == null ? au.lsbScan(w) : []);
    });
  }, [au, wavBytes]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!au) return null;
  const extract = (o) => {
    const b = au.lsbBits(wav, { bits: +o.bits, channels: o.channels, layout: o.layout, groupOrder: o.groupOrder, offset: +o.offset || 0, step: +o.step || 1 });
    const r = au.applyPrefix(b, o.prefix, o.bitOrder, 1 << 22);
    setManual({ bytes: r.bytes, note: `${o.bits} bit(s), ${o.channels}, ${o.layout}, ${o.bitOrder} first, prefix ${o.prefix}${r.declared != null ? ` (declares ${plural(r.declared, 'byte')})` : ''}${r.warnings && r.warnings.length ? ` - ${r.warnings.join('; ')}` : ''}` });
  };
  const load = (r) => { setSel(r); setBits(r.opts.bits); setChannels(r.opts.channels); setLayout(r.opts.layout); setGroupOrder(r.opts.groupOrder || 'msb'); setBitOrder(r.bitOrder); setPrefix(r.prefix); extract({ ...r.opts, bitOrder: r.bitOrder, prefix: r.prefix, offset: 0, step: 1 }); };
  const multi = wav && wav.numChannels > 1;
  return (
    <ToolCard title="LSB layouts - exact samples" tool={tool}
      actions={wav && <button type="button" className="sa-btn primary" onClick={() => extract({ bits, channels, layout, groupOrder, bitOrder, prefix, offset, step })}><Play size={13} /> Extract</button>}>
      {rows && rows.length > 0 && (
        <DataTable maxHeight={260} onRowClick={load} rowClass={(r) => (sel === r ? 'selected' : '')}
          columns={[
            { key: 'score', label: 'Score', mono: true, align: 'right', render: (r) => r.score.toFixed(2) },
            { key: 'layout', label: 'Layout', mono: true, render: (r) => `${r.opts.bits} LSB ${r.opts.channels} ${({ sample: 'per sample', stegolsb: 'all sample bytes', bytes: 'every byte' })[r.opts.layout] || r.opts.layout}${r.opts.bits > 1 ? ` ${r.opts.groupOrder}` : ''}, ${r.bitOrder} first` },
            { key: 'prefix', label: 'Length prefix', mono: true, render: (r) => (r.prefix === 'none' ? '-' : `${r.prefix} = ${fmtInt(r.declared)}`) },
            { key: 'magic', label: 'Found', render: (r) => r.magic || (r.printable > 0.95 ? 'text' : '') },
            { key: 'prev', label: 'Start', render: (r) => <span className="sa-mono sa-wrap">{Array.from(r.preview.subarray(0, 48), (c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : '.')).join('')}</span> },
          ]}
          rows={rows.slice(0, 40)} />
      )}
      {rows && !rows.length && <p className="sa-muted">Sample LSB layouts need integer PCM.</p>}
      {wav && (
        <div className="sa-spec-controls sa-mt">
          <label className="sa-ctl"><span>Bits</span><Seg small value={bits} onChange={setBits} options={[1, 2, 3, 4].map((v) => ({ value: v, label: String(v) }))} /></label>
          {multi && <label className="sa-ctl"><span>Channels</span><Seg small value={channels} onChange={setChannels} options={[{ value: 'all', label: 'Interleaved' }, { value: 'left', label: 'Left' }, { value: 'right', label: 'Right' }]} /></label>}
          <label className="sa-ctl" title="per sample, or every byte of the sample data (WavSteg style)"><span>Layout</span><Seg small value={layout} onChange={setLayout} options={[{ value: 'sample', label: 'Per sample' }, { value: 'stegolsb', label: 'Per sample, all bytes' }, { value: 'bytes', label: 'Every byte' }]} /></label>
          <label className="sa-ctl"><span>Bit order</span><Seg small value={bitOrder} onChange={setBitOrder} options={[{ value: 'msb', label: 'MSB first' }, { value: 'lsb', label: 'LSB first' }]} /></label>
          <label className="sa-ctl"><span>Length prefix</span>
            <select className="sa-input sm" value={prefix} onChange={(e) => setPrefix(e.target.value)}>{['none', 'u32be', 'u32le', 'u32be-bits', 'ascii-colon'].map((v) => <option key={v} value={v}>{v}</option>)}</select>
          </label>
          <label className="sa-ctl"><span>Offset / step</span><span className="sa-row"><input className="sa-input xs" type="number" min="0" value={offset} onChange={(e) => setOffset(e.target.value)} /><input className="sa-input xs" type="number" min="1" value={step} onChange={(e) => setStep(e.target.value)} /></span></label>
        </div>
      )}
      {manual && <BytesResult bytes={manual.bytes} name={`${name}_lsb`} note={manual.note} />}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// Transform and carrier demodulation (results can replace the working audio)
// ---------------------------------------------------------------------------
export function TransformTab({ au, wav, pcm, rate, label, onAnalyse, name }) {
  const tool = useTool();
  const [out, setOut] = useState(null);
  const [bands, setBands] = useState(null);
  const [fc, setFc] = useState('');
  const [mode, setMode] = useState('am');
  const [bw, setBw] = useState(3000);
  useEffect(() => { if (au && pcm) { try { setBands(au.bandEnergy(pcm, rate)); } catch (e) { setBands(null); } } }, [au, pcm, rate]);
  if (!au) return null;
  const transform = (kind, value, lbl) => tool.run(async (p) => {
    p(0, 1, lbl); await tick();
    const r = au.transformPcm(wav.floats, rate, kind, value);
    setOut({ bytes: au.writeWav(r.channels, r.rate, 16), label: lbl });
  });
  const demod = (f) => tool.run(async (p) => {
    p(0, 1, 'Demodulating'); await tick();
    const freq = f != null ? f : +fc;
    const d = au.demodCarrier(pcm, rate, { fc: freq || 0, mode, bandwidth: +bw || 3000 });
    const sig = d.pcm || d.audio || d.out || d;
    const outRate = d.rate || rate;
    setOut({ bytes: au.writeWav([sig instanceof Float32Array ? sig : Float32Array.from(sig)], outRate, 16), label: `${mode.toUpperCase()} demodulated at ${Math.round(d.fc || freq)} Hz` });
  });
  return (
    <div className="sa-stack">
      <ToolCard title="Transform" tool={tool}>
        <div className="sa-btn-grid">
          <button type="button" className="sa-btn" onClick={() => transform('reverse', 0, 'Reversed')}>Reverse</button>
          {[0.25, 0.5, 2, 4].map((v) => <button key={v} type="button" className="sa-btn" onClick={() => transform('speed', v, `Speed x${v}`)}>Speed x{v}</button>)}
          <button type="button" className="sa-btn" onClick={() => transform('invert', 0, 'Polarity inverted')}>Invert polarity</button>
          {wav.channels > 1 && <button type="button" className="sa-btn" onClick={() => transform('swap', 0, 'Channels swapped')}>Swap channels</button>}
          <button type="button" className="sa-btn" onClick={() => transform('normalize', 0, 'Normalized')}>Normalize</button>
        </div>
      </ToolCard>
      <ToolCard title={`Carrier demodulation - ${label}`}>
        {bands && (
          <>
            {bands.carriers && bands.carriers.length > 0
              ? <div className="sa-detect-line"><span>Narrowband carriers:</span>{bands.carriers.slice(0, 6).map((c) => <button key={c.freq} type="button" className="sa-btn sm" onClick={() => { setFc(String(c.freq)); demod(c.freq); }}>{c.freq} Hz ({c.snrDb.toFixed(0)} dB)</button>)}</div>
              : <p className="sa-muted">No narrowband carrier above 15 kHz.</p>}
            <div className="sa-bands">{bands.bands.map((b) => <span key={b.lo} className="sa-band" title={`${b.lo}-${b.hi} Hz: ${b.db.toFixed(1)} dB`} onClick={() => { const f = Math.round((b.lo + b.hi) / 2); setFc(String(f)); setBw(Math.min(6000, b.hi - b.lo)); }}><b style={{ height: `${Math.max(4, 100 + b.db)}%` }} /><i>{b.lo / 1000}k</i></span>)}</div>
          </>
        )}
        <div className="sa-spec-controls">
          <label className="sa-ctl"><span>Carrier Hz</span><input className="sa-input sm" type="number" value={fc} onChange={(e) => setFc(e.target.value)} placeholder="auto" /></label>
          <label className="sa-ctl"><span>Mode</span><Seg small value={mode} onChange={setMode} options={[{ value: 'am', label: 'AM' }, { value: 'fm', label: 'FM' }, { value: 'usb', label: 'USB' }, { value: 'lsb', label: 'LSB' }]} /></label>
          <label className="sa-ctl"><span>Bandwidth Hz</span><input className="sa-input sm" type="number" value={bw} onChange={(e) => setBw(e.target.value)} /></label>
          <button type="button" className="sa-btn primary" onClick={() => demod()} disabled={tool.busy}><Play size={13} /> Demodulate</button>
        </div>
      </ToolCard>
      {out && (
        <ToolCard title={`Result - ${out.label}`}
          actions={(
            <>
              <button type="button" className="sa-btn" onClick={() => downloadBytes(out.bytes, `${name}_${out.label.replace(/\W+/g, '_').toLowerCase()}.wav`, 'audio/wav')}><Download size={13} /> WAV</button>
              <button type="button" className="sa-btn primary" onClick={() => onAnalyse(out.bytes, out.label)}>Analyze this</button>
            </>
          )}>
          <AudioPlayer wavBytes={out.bytes} />
        </ToolCard>
      )}
    </div>
  );
}

export function WorkingBanner({ label, onBack }) {
  return (
    <div className="sa-note sa-row">
      <span>Analyzing: <strong>{label}</strong></span>
      <span className="sa-gap" />
      <button type="button" className="sa-btn sm" onClick={onBack}><RotateCcw size={13} /> Back to the original</button>
    </div>
  );
}

// ---------------------------------------------------------------------------
// MP3 side-info bit channels
// ---------------------------------------------------------------------------
const MP3_FIELDS = [
  ['part23-parity', 'part2_3_length parity (all granules)', 'Channel used by MP3Stego'],
  ['part23-parity-ch0', 'part2_3_length parity, first channel', ''],
  ['globalgain-lsb', 'global_gain LSB', ''],
  ['private-side', 'Side-info private bits', ''],
  ['header-private', 'Header private bit', ''],
  ['header-copyright', 'Header copyright bit', ''],
  ['header-original', 'Header original bit', ''],
  ['header-padding', 'Header padding bit', ''],
];
export function Mp3BitsCard({ au, bytes, name }) {
  const si = useMemo(() => { if (!au) return null; try { return au.mp3SideInfo(bytes); } catch (e) { return { error: e.message, frames: [] }; } }, [au, bytes]);
  const [field, setField] = useState(null);
  const [msb, setMsb] = useState(true);
  if (!au || !si || !si.frames.length) return null;
  const bits = field ? au.mp3BitStream(bytes, si, field) : null;
  const packed = bits ? au.packBits(Uint8Array.from(bits), msb) : null;
  return (
    <ToolCard title={`MP3 side-information channels - ${fmtInt(si.frames.length)} Layer III frames`}>
      <div className="sa-detect-line">
        {si.reservoir && (si.reservoir.violations ? <Verdict level="possible">{si.reservoir.violations} bit-reservoir violations</Verdict> : <Verdict level="clean">Bit reservoir consistent</Verdict>)}
        <span className="sa-gap" />
        <Seg small value={msb} onChange={setMsb} options={[{ value: true, label: 'MSB first' }, { value: false, label: 'LSB first' }]} />
      </div>
      <div className="sa-btn-grid">{MP3_FIELDS.map(([k, l, t]) => <button key={k} type="button" title={t} className={`sa-btn ${field === k ? 'active' : ''}`} onClick={() => setField(k)}>{l}</button>)}</div>
      {packed && <BytesResult bytes={packed} name={`${name}_${field}`} note={`${plural(bits.length, 'bit')}`} />}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// MIDI and tracker workspaces
// ---------------------------------------------------------------------------
const MIDI_SOURCES = [['velocity-lsb', 'Velocity LSB'], ['velocity', 'Velocities'], ['note', 'Note numbers'], ['note-name', 'Note names'], ['duration-lsb', 'Duration LSB'], ['duration', 'Durations'], ['delta-lsb', 'Delta-time LSB'], ['program', 'Program changes'], ['controller', 'Controller values'], ['sysex', 'SysEx bytes']];

function MidiView({ au, bytes, name }) {
  const m = useMemo(() => { try { return au.parseMidi(bytes); } catch (e) { return { ok: false, error: e.message }; } }, [au, bytes]);
  const [src, setSrc] = useState('velocity-lsb');
  const ch = useMemo(() => { if (!m.ok) return null; try { return au.midiChannelData(m, src); } catch (e) { return { text: e.message }; } }, [au, m, src]);
  if (!m.ok) return <div className="sa-error">{m.error || 'Not a readable MIDI file.'}</div>;
  return (
    <div className="sa-stack">
      <ToolCard title={`MIDI format ${m.format} - ${m.ntracks} track(s), ${plural(m.notes.length, 'note')}`}>
        <div className="sa-detect-line">
          {m.zeroVelocityOrphans && m.zeroVelocityOrphans.length ? <Verdict level="clean">{m.zeroVelocityOrphans.length} note-ons with velocity 0</Verdict> : null}
          {m.sysex && m.sysex.length > 0 && <Verdict level="clean">{m.sysex.length} SysEx messages</Verdict>}
          {m.seqSpecific && m.seqSpecific.length > 0 && <Verdict level="clean">{m.seqSpecific.length} sequencer-specific events</Verdict>}
          {(m.warnings || []).map((w) => <Verdict key={w} level="inconclusive">{w}</Verdict>)}
        </div>
        {m.texts && m.texts.length > 0 && <DataTable maxHeight={200} columns={[{ key: 'track', label: 'Track', mono: true }, { key: 'type', label: 'Kind', render: (t) => t.kind || t.typeName || t.type }, { key: 'text', label: 'Text', render: (t) => <span className="sa-wrap">{t.text}</span> }]} rows={m.texts} />}
      </ToolCard>
      <ToolCard title="Data channels">
        <div className="sa-btn-grid">{MIDI_SOURCES.map(([k, l]) => <button key={k} type="button" className={`sa-btn ${src === k ? 'active' : ''}`} onClick={() => setSrc(k)}>{l}</button>)}</div>
        {ch && <TextResult text={ch.text} filename={`${name}_${src}.txt`} rows={4} label={`${MIDI_SOURCES.find((s) => s[0] === src)[1]}${ch.bits ? ` - ${plural(ch.bits.length, 'bit')}` : ch.values ? ` - ${plural(ch.values.length, 'value')}` : ''}`} />}
      </ToolCard>
      <ToolCard title="Notes">
        <DataTable maxHeight={300} columns={[{ key: 'track', label: 'Track', mono: true }, { key: 'channel', label: 'Ch', mono: true }, { key: 'name', label: 'Note', mono: true }, { key: 'velocity', label: 'Velocity', mono: true, align: 'right' }, { key: 'start', label: 'Start', mono: true, render: (n) => fmtS(n.start) }, { key: 'duration', label: 'Length', mono: true, render: (n) => fmtS(n.duration) }]} rows={m.notes.slice(0, 2000)} />
      </ToolCard>
    </div>
  );
}

function TrackerView({ au, bytes, name }) {
  const t = useMemo(() => { try { return au.parseTracker(bytes); } catch (e) { return { ok: false, error: e.message }; } }, [au, bytes]);
  if (!t.ok) return <div className="sa-error">{t.error || 'Not a readable tracker module.'}</div>;
  const text = t.texts.map((x) => x.text).join('\n');
  return (
    <div className="sa-stack">
      <ToolCard title={`${t.format} module - "${t.title || ''}"`}>
        <div className="sa-detect-line">
          {t.unusedPatterns && t.unusedPatterns.length > 0 && <Verdict level="possible">{t.unusedPatterns.length} patterns never played</Verdict>}
          {t.trailing && t.trailing.length > 0 && <Verdict level="possible">{plural(t.trailing.length, 'byte')} after the module</Verdict>}
          {(t.warnings || []).map((w) => <Verdict key={w} level="inconclusive">{w}</Verdict>)}
        </div>
        <TextResult text={text} filename={`${name}_texts.txt`} rows={8} label="Title, sample and instrument names, message (often carry text)" />
        {t.message && <TextResult text={t.message} filename={`${name}_message.txt`} rows={4} label="Song message" />}
      </ToolCard>
      {t.texts.length > 0 && <ToolCard title="Text fields"><DataTable maxHeight={300} columns={[{ key: 'kind', label: 'Field' }, { key: 'index', label: '#', mono: true }, { key: 'text', label: 'Text', mono: true, render: (x) => <span className="sa-wrap">{x.text}</span> }]} rows={t.texts} /></ToolCard>}
    </div>
  );
}

export function MusicWorkspace({ analysis }) {
  const au = useAu();
  const base = (analysis.name || 'music').replace(/\.[^.]+$/, '');
  const ctx = { bytes: analysis.bytes, name: base, analysis };
  if (!au) return <p className="sa-muted">Loading the audio library...</p>;
  const tabs = [
    { id: 'main', label: analysis.kind === 'midi' ? 'MIDI' : 'Module', render: () => (analysis.kind === 'midi' ? <MidiView au={au} bytes={analysis.bytes} name={base} /> : <TrackerView au={au} bytes={analysis.bytes} name={base} />) },
    { id: 'raw', label: 'Hidden data', render: () => <RawBytesTools bytes={analysis.bytes} name={base} /> },
  ];
  return <div className="sa-workspace"><TabbedWorkspace tabs={tabs} ctx={ctx} info={`${analysis.format} - ${plural(analysis.bytes.length, 'byte')}`} /></div>;
}
