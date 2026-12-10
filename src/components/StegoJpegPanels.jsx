/**
 * JPEG views over the stegjpeg library (lazy; nothing renders when missing):
 * structure from the marker walk, DCT coefficient histograms with detector
 * cards, and extraction from DCT coefficients with try-all and wordlists.
 */

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Play, Square, KeyRound } from 'lucide-react';
import {
  useTool, ToolCard, Seg, Verdict, DataTable, BytesResult, Chart, Progress, fmtInt, hex2, HowTo, plural } from './StegoShared.jsx';
import { usePasswords } from './StegoReport.jsx';
import { neutralText } from '../lib/stegformats/toolLabels.js';

const JP = import.meta.glob(['../lib/stegjpeg/ops.js', '../lib/stegformats/jpegReport.js']);
let jpPromise = null;
export function useJpeg() {
  const [jp, setJp] = useState(null);
  useEffect(() => {
    let alive = true;
    const a = JP['../lib/stegjpeg/ops.js'], b = JP['../lib/stegformats/jpegReport.js'];
    if (!a || !b) return undefined;
    if (!jpPromise) jpPromise = Promise.all([a(), b()]).then(([x, y]) => ({ ...x, ...y })).catch(() => null);
    jpPromise.then((m) => { if (alive) setJp(m); });
    return () => { alive = false; };
  }, []);
  return jp;
}

const tick = () => new Promise((r) => setTimeout(r, 0));
const hexOff = (o) => `${o} (0x${o.toString(16)})`;

function Seg8x8({ table }) {
  return (
    <div className="sa-qgrid">{Array.from(table, (v, i) => <span key={i}>{v}</span>)}</div>
  );
}

function Thumb({ bytes, t }) {
  const [url, setUrl] = useState(null);
  useEffect(() => {
    if (!t || t.offset == null || !t.length) return undefined;
    const isJpeg = bytes[t.offset] === 0xff && bytes[t.offset + 1] === 0xd8;
    if (!isJpeg) return undefined;
    const u = URL.createObjectURL(new Blob([bytes.subarray(t.offset, t.offset + t.length)], { type: 'image/jpeg' }));
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [bytes, t]);
  return (
    <div className="sa-thumb">
      {url ? <img src={url} alt={`${t.source} thumbnail`} /> : <span className="sa-muted">{t.format || 'raw'} thumbnail</span>}
      <span className="sa-muted">{t.source}, {plural(t.length || 0, 'byte')} at {t.offset}</span>
    </div>
  );
}

export function JpegStructure({ jp, bytes, name }) {
  const s = useMemo(() => { try { return jp.inspectJpeg(bytes); } catch (e) { return { ok: false, error: e.message }; } }, [jp, bytes]);
  const [sel, setSel] = useState(null);
  if (!s.markers) return <div className="sa-error">{s.error || 'Marker walk failed.'}</div>;
  const f = s.frame;
  const trailing = s.trailing && s.trailing.length ? bytes.subarray(s.trailing.offset, s.trailing.offset + s.trailing.length) : null;
  return (
    <>
      <ToolCard title={`JPEG segments - ${s.markers.length}`}>
        <div className="sa-detect-line">
          {f && <span className="sa-mono">{f.width} x {f.height}, {f.progressive ? 'progressive' : f.type || 'baseline'}, {f.chromaSubsampling}, {f.components.length} component(s)</span>}
          {trailing ? <Verdict level="detected">{plural(trailing.length, 'byte')} after EOI</Verdict> : <Verdict level="clean">Nothing after EOI</Verdict>}
          {s.gaps && s.gaps.length > 0 && <Verdict level="possible">{s.gaps.length} gap(s) between segments</Verdict>}
          {(s.warnings || []).slice(0, 4).map((w) => <Verdict key={w} level="inconclusive">{w}</Verdict>)}
        </div>
        <DataTable maxHeight={280} onRowClick={(r) => setSel(r)} rowClass={(r) => (sel === r ? 'selected' : '')}
          columns={[
            { key: 'offset', label: 'Offset', mono: true, render: (r) => hexOff(r.offset) },
            { key: 'marker', label: 'Marker', mono: true, render: (r) => `FF${hex2(r.marker & 0xff).toUpperCase()}` },
            { key: 'name', label: 'Segment' },
            { key: 'length', label: 'Length', mono: true, align: 'right', render: (r) => fmtInt(r.length || 0) },
            { key: 'app', label: 'Content', render: (r) => { const a = s.app.find((x) => x.offset === r.offset); return a ? <span className="sa-wrap">{[a.kind, a.label || a.description || a.identifier].filter(Boolean).join(' - ')}</span> : ''; } },
          ]}
          rows={s.markers} />
        {sel && <BytesResult bytes={bytes.subarray(sel.offset, sel.offset + Math.max(2, (sel.length || 0) + 2))} name={`${name}_${sel.name}_${sel.offset}`} note={`${sel.name} at ${hexOff(sel.offset)}`} />}
        {trailing && <><h5 className="sa-h5">After EOI</h5><BytesResult bytes={trailing} name={`${name}_after_eoi`} /></>}
        {s.gaps && s.gaps.map((g, i) => <BytesResult key={i} bytes={bytes.subarray(g.offset, g.offset + g.length)} name={`${name}_gap_${i}`} note={`gap at ${hexOff(g.offset)}`} />)}
      </ToolCard>
      <ToolCard title="Quantisation tables">
        <div className="sa-qtables">
          {s.quantTables.map((q) => (
            <div key={`${q.id}-${q.segmentOffset}`} className="sa-vcard">
              <div className="sa-vcard-head"><h5>Table {q.id}</h5>{q.estimatedQuality != null ? <span className="sa-tag">quality {q.estimatedQuality}{q.qualityApproximate ? ' (approx.)' : ''}</span> : <span className="sa-tag">custom table</span>}</div>
              <Seg8x8 table={q.natural} />
              <p className="sa-vline sa-muted">{q.standardTable ? `standard ${q.standardTable} table scaled` : 'non-standard table'}{q.precision ? ', 16-bit' : ''}</p>
            </div>
          ))}
        </div>
      </ToolCard>
      {(s.comments.length > 0 || s.thumbnails.length > 0) && (
        <ToolCard title="Comments and thumbnails">
          {s.comments.map((c) => <p key={c.offset} className="sa-vline sa-mono sa-wrap">COM at {c.offset}: {c.text}</p>)}
          <div className="sa-thumbs">{s.thumbnails.map((t, i) => <Thumb key={i} bytes={bytes} t={t} />)}</div>
        </ToolCard>
      )}
      {s.progressiveScanScript && (
        <ToolCard title="Progressive scan script">
          <DataTable maxHeight={200} columns={[{ key: 'c', label: 'Components', mono: true, render: (x) => x.components.join(',') }, { key: 'band', label: 'Band' }, { key: 'pass', label: 'Pass' }, { key: 'al', label: 'Ah / Al', mono: true, render: (x) => `${x.Ah} / ${x.Al}` }]} rows={s.progressiveScanScript} />
        </ToolCard>
      )}
    </>
  );
}

// ---------------------------------------------------------------------------
// DCT histograms and detectors
// ---------------------------------------------------------------------------
// Detector names are shown as the library reports them (real scheme names).
const neutralName = (n) => String(n);
// detector statistics: at most Worth a look
const VERDICT = { likely: 'possible', inconclusive: 'inconclusive', 'nothing found': 'neutral' };
const VLABEL = { likely: 'embedding signature', inconclusive: 'inconclusive statistic', 'nothing found': 'not proof of a clean file' };

export function DctTab({ jp, bytes }) {
  const tool = useTool();
  const [h, setH] = useState(null);
  const [det, setDet] = useState(null);
  const [freq, setFreq] = useState(-1);
  const [range, setRange] = useState(12);
  useEffect(() => {
    tool.run(async (p) => {
      p(0, 2, 'Decoding DCT coefficients'); await tick();
      setH(jp.jpegHistogramData(bytes, 20));
      p(1, 2, 'Running detectors'); await tick();
      setDet(jp.jpegDetectors(bytes));
    });
  }, [jp, bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  const series = useMemo(() => {
    if (!h || !h.ok) return null;
    const src = freq < 0 ? h.global : h.perFrequency[freq];
    const from = h.range - range, to = h.range + range + 1;
    return { values: src.counts.slice(from, to), labels: h.values.slice(from, to) };
  }, [h, freq, range]);
  return (
    <div className="sa-stack">
      <ToolCard title="DCT coefficient histogram" tool={tool}
        actions={(
          <>
            <select className="sa-input sm" value={freq} onChange={(e) => setFreq(+e.target.value)} title="All AC coefficients, or one frequency (zig-zag index)">
              <option value={-1}>All AC</option>
              {Array.from({ length: 63 }, (_, i) => i + 1).map((i) => <option key={i} value={i}>Frequency {i}</option>)}
            </select>
            <Seg small value={range} onChange={setRange} options={[{ value: 6, label: '+-6' }, { value: 12, label: '+-12' }, { value: 20, label: '+-20' }]} />
          </>
        )}>
        {h && !h.ok && <div className="sa-error">{h.error}</div>}
        {series && (
          <>
            <Chart kind="bars" height={170} series={[{ values: series.values, color: '#9d7be0', label: 'count' }]} xLabel={(i) => `coefficient ${series.labels[i]}`} yLabel="coefficients per value" />
            <p className="sa-vline sa-mono">{fmtInt(h.totals.acCoefficients)} AC - zeros {fmtInt(h.totals.zeros)} - +1 {fmtInt(h.totals.ones)} - -1 {fmtInt(h.totals.minusOnes)}</p>
          </>
        )}
      </ToolCard>
      {det && det.results && (
        <ToolCard title="DCT detectors">
          <HowTo>The chi-square test is strong on sequential DCT LSB embedding (no false alarms on 202 clean images). Password-seeded schemes are not reliably detected by any test here, and the matrix-encoding calibration is weak below 50% load: "nothing found" never means clean.</HowTo>
          <div className="sa-verdicts">
            {det.results.map((r) => (
              <div key={r.id} className="sa-vcard">
                <div className="sa-vcard-head"><h5 title={r.name}>{neutralName(r.name)}</h5><Verdict level={VERDICT[r.verdict] || 'inconclusive'}>{VLABEL[r.verdict] || r.verdict}</Verdict></div>
                {r.score != null && <div className="sa-big">{typeof r.score === 'number' ? r.score.toFixed(3) : r.score}{r.threshold != null && <small> threshold {r.threshold}</small>}</div>}
                {r.detail && <HowTo label="Details">{neutralText(typeof r.detail === 'string' ? r.detail : JSON.stringify(r.detail))}</HowTo>}
              </div>
            ))}
          </div>
          {Array.isArray(det.chiCurve) && det.chiCurve.length > 1 && <Chart kind="line" height={90} yMax={1} series={[{ values: det.chiCurve.map((v) => (typeof v === 'number' ? v : v.p)), color: '#9d7be0', label: 'p' }]} xLabel={(i) => `first ${Math.round(((i + 1) / det.chiCurve.length) * 100)}% of coefficients`} yLabel="chi-square p over a growing share of the coefficients" />}
        </ToolCard>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Extraction from DCT
// ---------------------------------------------------------------------------
export function DctExtract({ jp, bytes, name }) {
  const { list } = usePasswords();
  const [scheme, setScheme] = useState('jsteg_magic');
  const [pw, setPw] = useState('');
  const [one, setOne] = useState(null);
  const [all, setAll] = useState(null); // { running, done, total, label, rows }
  const signal = useRef({ aborted: false });
  useEffect(() => () => { signal.current.aborted = true; }, []);
  const schemes = jp.JPEG_SCHEMES;
  const info = schemes.find((s) => s.id === scheme);

  const runOne = async () => {
    setOne({ busy: true });
    await tick();
    let r;
    try { r = jp.extractWith(scheme, bytes, { ...jp.optsFor(scheme, pw), maxBytes: 1 << 20 }); } catch (e) { r = { ok: false, error: e.message }; }
    setOne({ r, rank: jp.rankPayload(scheme, r) });
  };

  // Stage-based progress (never above 100%) with rate and ETA; a slow stage can be skipped.
  const skipRef = useRef(false);
  const stage = (label, done, total, t0) => {
    const el = (performance.now() - t0) / 1000;
    const rate = el > 0.5 ? done / el : 0;
    const eta = rate > 0 ? (total - done) / rate : null;
    const fmtEta = (sec) => (sec == null ? '' : sec > 3600 ? `${(sec / 3600).toFixed(1)} h` : sec > 90 ? `${Math.round(sec / 60)} min` : `${Math.round(sec)} s`);
    setAll((x) => ({ ...x, stage: { label, done: Math.min(done, total), total, rate, eta: fmtEta(eta) } }));
  };
  const runAll = async () => {
    signal.current = { aborted: false };
    const words = [...new Set(['', ...list])];
    const pw = words.slice(1);
    const rows = [];
    const push = (row) => { rows.push(row); rows.sort((a, b) => b.score - a.score); };
    setAll({ running: true, rows: [], stage: null });
    // 1) every scheme with the empty password / tool default (fast)
    let t0 = performance.now();
    for (let i = 0; i < schemes.length && !signal.current.aborted; i++) {
      const s = schemes[i];
      stage(`${s.label} - tool default password`, i, schemes.length, t0); await tick();
      let r; try { r = jp.extractWith(s.id, bytes, s.id === 'dct_lsb' ? { maxBytes: 4096 } : {}); } catch (e) { r = { ok: false, error: e.message }; }
      push({ scheme: s.id, label: s.label, tool: s.tool, password: '(tool default)', ...jp.rankPayload(s.id, r), data: r && r.data });
      setAll((x) => ({ ...x, rows: [...rows] }));
    }
    if (pw.length && !signal.current.aborted) {
      // 2) Steghide: fast wordlist attack
      skipRef.current = false;
      t0 = performance.now();
      const sig = { get aborted() { return signal.current.aborted || skipRef.current; } };
      try {
        const c = await jp.crackSteghide(bytes, { wordlist: pw, useBuiltin: false, signal: sig, onProgress: (q) => stage('Steghide (graph-based sample exchange)', q.tried, q.total, t0) });
        if (c.found) push({ scheme: 'steghide', label: 'Steghide', tool: 'Steghide', password: c.password, ...jp.rankPayload('steghide', c.result), data: c.result.data });
      } catch (e) { /* not a carrier */ }
      setAll((x) => ({ ...x, rows: [...rows] }));
      // 3) seeded schemes, fastest first; chunked library attacks, each can be skipped
      for (const [fn, sid] of [[jp.crackOutguess, 'outguess'], [jp.crackF5, 'f5']]) {
        if (signal.current.aborted || !fn) continue;
        skipRef.current = false;
        const s = schemes.find((x) => x.id === sid);
        t0 = performance.now();
        if (sid === 'f5' && jp.f5CrackEstimate) { try { const est = jp.f5CrackEstimate(bytes, 1); if (est && est.msPerCandidate) setAll((x) => ({ ...x, f5ms: est.msPerCandidate })); } catch (e) { /* estimate only */ } }
        try {
          const c = await fn(bytes, { wordlist: pw, signal: sig, onProgress: (q) => stage(s.label, q.tried, q.total, t0) });
          if (c && c.found) push({ scheme: sid, label: s.label, tool: s.tool, password: c.password, ...jp.rankPayload(sid, { ...c.result, plausibility: c.plausibility }), data: c.result && c.result.data });
        } catch (e) { /* not this scheme */ }
        setAll((x) => ({ ...x, rows: [...rows] }));
      }
    }
    setAll((x) => ({ ...x, running: false, stage: null, cancelled: signal.current.aborted, rows: [...rows] }));
  };

  return (
    <div className="sa-stack">
      <ToolCard title="Extract from DCT coefficients"
        actions={<button type="button" className="sa-btn primary" onClick={runOne} disabled={one && one.busy}><Play size={13} /> Extract</button>}>
        <div className="sa-spec-controls">
          <label className="sa-ctl"><span>Scheme</span>
            <select className="sa-input" value={scheme} onChange={(e) => setScheme(e.target.value)} title={info ? info.desc || '' : ''}>
              {schemes.map((s) => <option key={s.id} value={s.id} title={s.desc || ''}>{s.label}{s.desc ? ` - ${s.desc}` : ''}</option>)}
            </select>
            {info && info.desc && <span className="sa-muted sa-small">{info.desc}</span>}
          </label>
          {info && info.password && <label className="sa-ctl"><span>Password</span><input className="sa-input" type="text" spellCheck={false} autoComplete="off" value={pw} onChange={(e) => setPw(e.target.value)} placeholder="empty = tool default" /></label>}
        </div>
        {one && one.busy && <Progress busy progress={{ label: 'Extracting' }} />}
        {one && one.r && (one.rank.score >= 80 && one.r.data
          ? <><Verdict level="detected">{one.rank.why}</Verdict><BytesResult bytes={one.r.data} name={`${name}_${jp.SCHEME_SLUG[scheme] || 'dct'}`} /></>
          : one.rank.implausible && one.r.data
            ? <details className="sa-details"><summary>{one.rank.why} - bytes</summary><BytesResult bytes={one.r.data} name={`${name}_${jp.SCHEME_SLUG[scheme] || 'dct'}_raw`} /></details>
            : <p className="sa-muted">Nothing recoverable with this scheme{info && info.password ? ' and password' : ''}{one.rank.why && one.rank.why !== 'nothing recoverable' ? `: ${one.rank.why}` : ''}.</p>)}
      </ToolCard>
      <ToolCard title="Try all schemes"
        actions={all && all.running
          ? <button type="button" className="sa-btn" onClick={() => { signal.current.aborted = true; }}><Square size={12} /> Cancel</button>
          : <button type="button" className="sa-btn primary" title="Every scheme with the empty password (tool defaults), then the Passwords list for the password-based schemes" onClick={runAll}><KeyRound size={13} /> Try all ({fmtInt(list.length)} password{list.length === 1 ? '' : 's'})</button>}>
        {all && all.running && all.stage && (
          <div className="sa-row">
            <Progress busy progress={{ done: all.stage.done, total: all.stage.total, label: `${all.stage.label}: ${fmtInt(all.stage.done)} / ${fmtInt(all.stage.total)}${all.stage.rate ? ` - ${fmtInt(Math.round(all.stage.rate))}/s` : ''}${all.stage.eta ? ` - about ${all.stage.eta} left` : ''}` }} />
            <button type="button" className="sa-btn sm" onClick={() => { skipRef.current = true; }}>Skip this scheme</button>
          </div>
        )}
        {all && all.rows.length > 0 && (
          <DataTable maxHeight={300}
            columns={[
              { key: 'score', label: 'Score', mono: true, align: 'right' },
              { key: 'label', label: 'Scheme', render: (r) => { const d = (schemes.find((x) => x.id === r.scheme) || {}).desc; return <span title={d || ''}>{r.label}{d ? <span className="sa-muted sa-small"> - {d}</span> : null}</span>; } },
              { key: 'password', label: 'Password', mono: true, render: (r) => (r.password === '' ? '(empty)' : r.password) },
              { key: 'why', label: 'Result', render: (r) => <span className="sa-wrap">{r.why}</span> },
            ]}
            rows={all.rows.filter((r) => !r.implausible)} />
        )}
        {all && all.rows.filter((r) => r.score >= 80 && r.data).slice(0, 3).map((r, i) => <BytesResult key={i} bytes={r.data} name={r.filename ? `${name}_${r.filename}` : `${name}_${jp.SCHEME_SLUG[r.scheme] || 'dct'}`} note={`${r.label} - ${r.why}`} />)}
        {all && all.rows.some((r) => r.implausible) && (
          <details className="sa-details"><summary>{plural(all.rows.filter((r) => r.implausible).length, 'result')} with data present but implausible (hidden)</summary>
            {all.rows.filter((r) => r.implausible && r.data).map((r, i) => <BytesResult key={i} bytes={r.data} name={`${name}_${jp.SCHEME_SLUG[r.scheme] || 'dct'}_raw`} note={`${r.label} - ${r.why}`} />)}
          </details>
        )}
        {all && !all.running && all.rows.length > 0 && !all.rows.some((r) => r.score >= 80) && <p className="sa-muted">No scheme produced a parsable payload{all.cancelled ? ' (cancelled)' : ''}. That does not prove the image is clean: add passwords or a wordlist and try again.</p>}
      </ToolCard>
    </div>
  );
}
