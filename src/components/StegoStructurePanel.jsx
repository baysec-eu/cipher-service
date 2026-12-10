/**
 * Structure tools for the Analyze workspace. Everything here runs on the
 * ORIGINAL uploaded file bytes (never the canvas-decoded pixels):
 *   - container structure (PNG / JPEG / GIF chunks + CRC, RIFF chunks), text chunks
 *   - data after the end-of-image / end-of-container marker
 *   - PNG dimension repair (IHDR CRC brute force)
 *   - EXIF / metadata
 *   - embedded file carving, strings, entropy map, appended-data container
 */

import { CopySaveSend } from './shared/index.js';
import React, { useEffect, useMemo, useState } from 'react';
import { Play, Wrench } from 'lucide-react';
import { chunkInspect, chunkInspectData, pngIhdrInfo, pngIhdrSearch, pngSetDimensions } from '../lib/steganography/stegFormats.js';
import { carveScanBytes, stringsFromBytes, entropyBlocks, exifRows } from '../lib/forensics/forensicsOps.js';
import { appendExtractBytes } from '../lib/steganography/appendedData.js';
import { mediaStructure, mpegHeaderBits, findContainerEnd } from '../lib/stegformats/index.js';
import { decryptString } from '../lib/crypto.js';
import { useWordlistRun, WordlistProgress } from './StegoReport.jsx';
import { bytesJob, LARGE_FILE, fmtMB } from './stegoBytesClient.js';

/** Auto-run on load only for files below the large-file limit. */
const autoRun = (bytes) => bytes.length <= LARGE_FILE;
const LargeNote = ({ bytes, busy, res }) => (!res && !busy && !autoRun(bytes) ? <p className="sa-muted">Large file ({fmtMB(bytes.length)}): runs in the background when you click.</p> : null);
const job = (bytes, type, params, progress) => bytesJob(bytes, type, params, (q) => progress(q.done, q.total, q.label));
import {
  useTool, yieldUI, ToolCard, TextResult, DataTable, BytesResult, Chart, DownloadButton, CopyButton,
  downloadBytes, downloadText, detectMagic, fmtInt, fmtBytes, Verdict, plural } from './StegoShared.jsx';

function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

/** Decode encoded image bytes (PNG/JPEG/...) to RGBA via the browser. */
export async function decodeImageBytes(bytes, mime = 'image/png') {
  const bmp = await createImageBitmap(new Blob([bytes], { type: mime }));
  const c = document.createElement('canvas');
  c.width = bmp.width; c.height = bmp.height;
  const ctx = c.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bmp, 0, 0);
  if (bmp.close) bmp.close();
  const d = ctx.getImageData(0, 0, c.width, c.height);
  return { data: d.data, width: c.width, height: c.height };
}

const STATUS_LABEL = { ok: 'OK', 'bad-crc': 'BAD CRC', unknown: 'Unknown type', truncated: 'Truncated' };

// ---------------------------------------------------------------------------
// Container structure (chunks / segments / RIFF) + trailing data
// ---------------------------------------------------------------------------
export function ContainerStructure({ bytes, name }) {
  const tool = useTool();
  const [res, setRes] = useState(null);
  const [report, setReport] = useState(null);

  const run = () => tool.run(async (progress) => {
    progress(0, 2, 'Parsing container');
    const data = chunkInspectData(bytes);
    await yieldUI();
    progress(1, 2, 'Building full report');
    const text = chunkInspect('data:application/octet-stream;base64,' + bytesToBase64(bytes), 'base64');
    setRes(data || { unrecognised: true });
    setReport(text);
  });

  const trailingBytes = res && res.trailing ? bytes.subarray(res.trailing.offset) : null;
  useEffect(() => { if (autoRun(bytes)) run(); }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <ToolCard title="Container structure" tool={tool}
      desc="Walks the file's chunks / segments, recomputes every PNG CRC-32, lists text chunks and reports bytes stored after the end-of-image marker (a classic hiding spot)."
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Inspect</button>}>
      {res && res.unrecognised && <p className="sa-note">Unrecognised container: structure parsing supports PNG, JPEG, GIF and RIFF (WAV / AVI / WebP). Use strings, carving and entropy below.</p>}
      {res && !res.unrecognised && (
        <>
          <div className="sa-detect-line">
            <span className="sa-tag">{res.format}</span>
            <span>{plural(res.size, 'byte')}</span>
            {res.dims && <span>{res.dims.width} x {res.dims.height}</span>}
            <span>{fmtInt(res.items.length)} chunks / segments</span>
            {res.badCrc > 0 && <Verdict level="possible">{res.badCrc} bad CRC</Verdict>}
            {res.trailing ? <Verdict level="possible">{plural(res.trailing.length, 'byte')} after end marker</Verdict> : res.endFound ? <Verdict level="clean">Nothing after end marker</Verdict> : <Verdict level="possible">End marker not found</Verdict>}
            {res.declaredTotal != null && res.declaredTotal !== res.size && <Verdict level="possible">RIFF header declares {plural(res.declaredTotal, 'byte')}</Verdict>}
          </div>
          <DataTable maxHeight={300}
            rowClass={(r) => (r.status !== 'ok' ? 'warn' : '')}
            columns={[
              { key: 'offset', label: 'Offset', mono: true, render: (r) => `${r.offset} (0x${r.offset.toString(16)})` },
              { key: 'type', label: 'Type', mono: true },
              { key: 'length', label: 'Length', mono: true, align: 'right', render: (r) => fmtInt(r.length) },
              ...(res.format === 'PNG' ? [{ key: 'crc', label: 'CRC stored / computed', mono: true, render: (r) => (r.crcStored ? `${r.crcStored} / ${r.crcComputed}` : '-') }] : []),
              { key: 'status', label: 'Status', render: (r) => <span className={`sa-status ${r.status}`}>{STATUS_LABEL[r.status] || r.status}</span> },
              { key: 'note', label: 'Details' },
            ]}
            rows={res.items} />
          {res.texts && res.texts.length > 0 && (
            <>
              <h5 className="sa-h5">Text chunks / comments ({res.texts.length})</h5>
              <DataTable maxHeight={240}
                columns={[
                  { key: 'kind', label: 'Kind', mono: true },
                  { key: 'key', label: 'Key', mono: true },
                  { key: 'value', label: 'Value', render: (r) => <span className="sa-wrap">{r.value}</span> },
                  { key: 'copy', label: '', render: (r) => <CopyButton small text={r.value} /> },
                ]}
                rows={res.texts} />
            </>
          )}
          {trailingBytes && (
            <>
              <h5 className="sa-h5">Data after the end marker - offset {fmtInt(res.trailing.offset)}, {plural(res.trailing.length, 'byte')}</h5>
              <BytesResult bytes={trailingBytes} name={`${name}_trailing`} />
            </>
          )}
        </>
      )}
      {report != null && <details className="sa-details"><summary>Full text report</summary><TextResult text={report} filename={`${name}_structure.txt`} rows={12} /></details>}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// PNG dimension repair
// ---------------------------------------------------------------------------
export function PngDimensionRepair({ bytes, name, onShowImage }) {
  const tool = useTool();
  const info = useMemo(() => { try { return pngIhdrInfo(bytes); } catch (e) { return { error: e.message }; } }, [bytes]);
  const [maxDim, setMaxDim] = useState(2048);
  const [matches, setMatches] = useState(null);

  const search = () => tool.run(async (progress) => {
    const max = Math.max(1, Math.min(8192, parseInt(maxDim, 10) || 2048));
    const found = [];
    const slice = Math.max(1, Math.floor(400000 / max)); // ~400k CRCs per slice
    for (let w = 1; w <= max; w += slice) {
      const to = Math.min(max, w + slice - 1);
      found.push(...pngIhdrSearch(bytes, w, to, max));
      progress(to, max, `Testing widths ${fmtInt(w)}-${fmtInt(to)} of ${fmtInt(max)}`);
      await yieldUI();
      if (found.length >= 16) break;
    }
    setMatches(found);
  });

  const apply = (w, h) => tool.run(async () => {
    const fixed = pngSetDimensions(bytes, w, h);
    const img = await decodeImageBytes(fixed).catch((e) => { throw new Error(`Repaired PNG could not be decoded at ${w} x ${h}: ${e.message}`); });
    onShowImage && onShowImage(img, `Repaired ${w} x ${h}`);
    downloadBytes(fixed, `${name}_fixed_${w}x${h}.png`, 'image/png');
  });

  if (info.error) return null;
  return (
    <ToolCard title="PNG dimension repair" tool={tool}
      desc="If the width or height in the IHDR header was edited to hide rows or columns, its stored CRC-32 no longer matches. Brute-forcing width x height against that CRC recovers the true size."
      actions={(
        <>
          <label className="sa-inline">Max side <input className="sa-input sm" type="number" min="16" max="8192" value={maxDim} onChange={(e) => setMaxDim(e.target.value)} /></label>
          <button type="button" className="sa-btn primary" onClick={search} disabled={tool.busy}><Wrench size={13} /> Search</button>
        </>
      )}>
      <div className="sa-detect-line">
        <span>Declared {info.width} x {info.height}</span>
        <span className="sa-mono">stored CRC {info.storedCrc.toString(16).padStart(8, '0')}</span>
        {info.crcOk ? <Verdict level="clean">CRC matches the declared size</Verdict> : <Verdict level="possible">CRC mismatch - size was altered</Verdict>}
      </div>
      {matches && (matches.length === 0
        ? <p className="sa-note">No width x height up to {fmtInt(maxDim)} reproduces the stored CRC. Raise the maximum side.</p>
        : (
          <DataTable maxHeight={200}
            columns={[
              { key: 'w', label: 'Width', mono: true, render: (r) => r[0] },
              { key: 'h', label: 'Height', mono: true, render: (r) => r[1] },
              { key: 'cur', label: '', render: (r) => (r[0] === info.width && r[1] === info.height ? 'declared size' : '') },
              { key: 'act', label: '', render: (r) => <button type="button" className="sa-btn sm" onClick={() => apply(r[0], r[1])}>View + download repaired PNG</button> },
            ]}
            rows={matches} />
        ))}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// EXIF / metadata
// ---------------------------------------------------------------------------
export function MetadataPanel({ bytes, name }) {
  const tool = useTool();
  const [res, setRes] = useState(null);
  const run = () => tool.run(async () => { setRes(await exifRows(bytes)); });
  const text = res ? res.rows.map(([k, v]) => `${k}\t${v}`).join('\n') : '';
  useEffect(() => { if (autoRun(bytes)) run(); }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <ToolCard title="Metadata (EXIF / XMP / IPTC / ICC)" tool={tool}
      desc="Camera, software, timestamps, GPS position and comment fields. Metadata often carries flags, hints or the tool that produced the file."
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Read metadata</button>}>
      {res && (res.rows.length === 0 ? <p className="sa-note">{res.note || 'No metadata found.'}</p> : (
        <>
          <div className="sa-detect-line">
            <span>{fmtInt(res.rows.length)} fields</span>
            {res.gps && <Verdict level="clean">GPS {res.gps.latitude.toFixed(6)}, {res.gps.longitude.toFixed(6)}</Verdict>}
            <span className="sa-gap" />
            <CopyButton small text={text} />
            <DownloadButton small onClick={() => downloadText(text, `${name}_metadata.tsv`)} />
          </div>
          <DataTable maxHeight={300} columns={[{ key: 0, label: 'Field', mono: true }, { key: 1, label: 'Value', render: (r) => <span className="sa-wrap">{r[1]}</span> }]} rows={res.rows} />
        </>
      ))}
    </ToolCard>
  );
}

// ---------------------------------------------------------------------------
// Raw byte tools: appended data, carving, strings, entropy
// ---------------------------------------------------------------------------
/** Try the shared wordlist against a password-encrypted payload (Embed mode's AES-GCM format). */
function DecryptWithWordlist({ payload, name }) {
  const wl = useWordlistRun();
  const [plain, setPlain] = useState(null);
  const text = useMemo(() => { try { return new TextDecoder('utf-8', { fatal: true }).decode(payload).trim(); } catch (e) { return null; } }, [payload]);
  if (!text || !/^[A-Za-z0-9+/=\s]{24,}$/.test(text)) return null;
  const go = async () => {
    setPlain(null);
    const r = await wl.run(async (pw) => { if (!pw) return null; try { return await decryptString(text, pw); } catch (e) { return null; } });
    if (r) setPlain(r.result);
  };
  return (
    <div className="sa-mt">
      <div className="sa-row">
        <span className="sa-muted">Payload looks like base64 ciphertext.</span>
        <button type="button" className="sa-btn" onClick={go} disabled={wl.state && wl.state.running}>Try passwords ({wl.size})</button>
      </div>
      <WordlistProgress state={wl.state} onCancel={wl.cancel} />
      {plain != null && <TextResult text={plain} filename={`${name}_decrypted.txt`} rows={4} label="Decrypted payload" />}
    </div>
  );
}

export function AppendedDataPanel({ bytes, name }) {
  const tool = useTool();
  const [res, setRes] = useState(null);
  const run = () => tool.run(async (progress) => {
    progress(0, 3, 'Checking for this app\'s appended-data container');
    setRes(await job(bytes, 'appended', {}, progress));
  });
  useEffect(() => { if (autoRun(bytes)) run(); }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <ToolCard title="Appended data" tool={tool}
      desc="Data hidden after the container's logical end still lets the file open normally. Checks the format's end marker and the appended-data container written by this tool's Embed mode."
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Check</button>}>
      <LargeNote bytes={bytes} busy={tool.busy} res={res} />
      {res && (
        <>
          <div className="sa-detect-line">
            {res.own ? <Verdict level="detected">Appended-data container found: {fmtInt(res.own.length)} byte payload</Verdict> : <Verdict level="clean">No appended-data container from this tool</Verdict>}
            {res.trailing ? <Verdict level="possible">{plural(res.trailing.length, 'byte')} after the end ({res.how}, offset {fmtInt(res.trailing.offset)})</Verdict>
              : <span className="sa-muted">{res.how ? `Nothing after the end (${res.how})` : ''}</span>}
          </div>
          {res.own && (<><h5 className="sa-h5">Container payload</h5><BytesResult bytes={res.own} name={`${name}_appended_payload`} /><DecryptWithWordlist payload={res.own} name={name} /></>)}
          {res.trailing && (<><h5 className="sa-h5">All bytes after the end marker</h5><BytesResult bytes={bytes.subarray(res.trailing.offset)} name={`${name}_trailing`} /></>)}
        </>
      )}
    </ToolCard>
  );
}

export function CarvePanel({ bytes, name }) {
  const tool = useTool();
  const [hits, setHits] = useState(null);
  const run = () => tool.run(async (progress) => {
    progress(0, 1, `Scanning ${fmtBytes(bytes.length)} for file signatures`);
    setHits(await job(bytes, 'carve', {}, progress));
  });
  const slice = (h) => bytes.subarray(h.offset, h.offset + h.length);
  const text = hits ? hits.map((h, i) => `[${i}] ${h.type}\toffset ${h.offset}\t${h.length} bytes${h.truncated ? ' (truncated)' : ''}${h.info ? '\t' + h.info : ''}`).join('\n') : '';
  useEffect(() => { if (autoRun(bytes)) run(); }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <ToolCard title="Embedded files" tool={tool}
      desc="Searches every offset for known file signatures (images, archives, documents, executables) and keeps only hits whose header parses as a real file, with its length taken from the format itself. The entry at offset 0 is the file itself."
      actions={<button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Carve</button>}>
      <LargeNote bytes={bytes} busy={tool.busy} res={hits} />
      {hits && (
        <>
          <div className="sa-detect-line">
            <span>{fmtInt(hits.length)} confirmed embedded file{hits.length === 1 ? '' : 's'}</span>
            {hits.filter((h) => h.offset > 0).length > 0 && <Verdict level="detected">{hits.filter((h) => h.offset > 0).length} inside the file</Verdict>}
            <span className="sa-gap" />
            {hits.length > 0 && <><CopyButton small text={text} /><DownloadButton small onClick={() => downloadText(text, `${name}_carve.txt`)} /></>}
          </div>
          <DataTable maxHeight={280}
            columns={[
              { key: 'i', label: '#', mono: true, render: (r, i) => i },
              { key: 'type', label: 'Type', render: (r) => (r.offset === 0 ? `${r.type} (the file itself)` : r.type) },
              { key: 'offset', label: 'Offset', mono: true, render: (r) => `${fmtInt(r.offset)} (0x${r.offset.toString(16)})` },
              { key: 'length', label: 'Length', mono: true, render: (r) => `${fmtInt(r.length)}${r.truncated ? ' (truncated)' : ''}` },
              { key: 'info', label: 'Details', render: (r) => <span className="sa-wrap">{[r.info, r.how].filter(Boolean).join(' - ')}</span> },
              { key: 'dl', label: '', render: (r, i) => { const s = slice(r); const m = detectMagic(s); const fn = `${name}_carved_${i}_${r.offset}.${m ? m.ext : 'bin'}`; return <CopySaveSend compact save={{ name: fn, data: s, type: m?.mime }} send={{ getValue: () => new File([s], fn, { type: m?.mime || 'application/octet-stream' }), meta: { name: fn, type: m?.mime }, targets: ['files', 'steganography', 'workbench'] }} />; } },
            ]}
            rows={hits} empty="No embedded files with a valid structure found." />
        </>
      )}
    </ToolCard>
  );
}

export function StringsPanel({ bytes, name }) {
  const tool = useTool();
  const [minLen, setMinLen] = useState(6);
  const [enc, setEnc] = useState('ascii');
  const [filter, setFilter] = useState('');
  const [list, setList] = useState(null);
  const run = () => tool.run(async (progress) => {
    progress(0, 1, 'Extracting strings');
    const r = await job(bytes, 'strings', { minLen, enc }, progress);
    if (r) { setList(r.list); setNotable(r.truncated ? r.notable : null); }
  });
  const [notable, setNotable] = useState(null);
  const SHOW = 20000; // lines rendered; the download has everything
  const fmtLine = (s) => `${String(s.offset).padStart(10)}  ${s.kind === 'utf16' ? '[u16]' : '     '} ${s.text}`;
  const shown = useMemo(() => {
    if (!list) return null;
    const f = filter.trim().toLowerCase();
    // When the list is capped, search the notable strings of the whole file too.
    const src = notable && f ? [...list, ...notable.filter((n) => n.offset > list[list.length - 1].offset)] : list;
    return src.filter((s) => !f || s.text.toLowerCase().includes(f));
  }, [list, notable, filter]);
  const text = useMemo(() => (shown ? shown.slice(0, SHOW).map(fmtLine).join('\n') : null), [shown]);
  useEffect(() => { if (autoRun(bytes)) run(); }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <ToolCard title="Strings" tool={tool}
      desc="Every run of printable characters with its byte offset. Flags, passwords and tool banners often sit in plain sight."
      actions={(
        <>
          <label className="sa-inline">Min length <input className="sa-input sm" type="number" min="2" max="256" value={minLen} onChange={(e) => setMinLen(e.target.value)} /></label>
          <select className="sa-select sm" value={enc} onChange={(e) => setEnc(e.target.value)}>
            <option value="ascii">ASCII</option><option value="utf16">UTF-16LE</option><option value="all">Both</option>
          </select>
          <button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Extract</button>
        </>
      )}>
      {list && (
        <>
          <div className="sa-detect-line">
            <span>{plural(list.length, 'string')}</span>
            <input className="sa-input" placeholder="Filter (substring)" value={filter} onChange={(e) => setFilter(e.target.value)} />
          </div>
          {notable && <p className="sa-muted">The list holds the first {plural(list.length, 'string')}; the filter also searches {plural(notable.length, 'notable string')} (16+ characters, braces, URLs, PEM) from the whole file.</p>}
          {notable && !filter && notable.length > 0 && <details className="sa-details"><summary>Notable strings in the whole file ({fmtInt(notable.length)})</summary><TextResult text={notable.slice(0, SHOW).map(fmtLine).join('\n')} filename={`${name}_notable_strings.txt`} rows={8} /></details>}
          <TextResult text={text} filename={`${name}_strings.txt`} rows={12} label={`${plural(Math.min(shown.length, SHOW), 'line')} shown${shown.length > SHOW ? ` of ${fmtInt(shown.length)}` : ''} (offset, string)`} />
        </>
      )}
    </ToolCard>
  );
}

export function EntropyPanel({ bytes, name }) {
  const tool = useTool();
  const [bs, setBs] = useState(() => (bytes.length > 64 * 1048576 ? 65536 : bytes.length > 4 * 1048576 ? 4096 : bytes.length > 262144 ? 1024 : 256));
  const [res, setRes] = useState(null);
  const run = () => tool.run(async (progress) => {
    progress(0, 1, 'Computing entropy per block');
    const r = await job(bytes, 'entropy', { blockSize: bs }, progress);
    if (r) setRes(r);
  });
  // Random data in an n-byte block measures below 8 bits/byte (estimator bias of about
  // 255 / (2 n ln 2)), so the "looks encrypted / compressed" line depends on the block size.
  const thr = res ? Math.min(7.5, 8 - 255 / (2 * res.blockSize * Math.LN2) - 0.3) : 7.5;
  const text = useMemo(() => {
    if (!res) return null;
    const lines = [`Entropy map - ${bytes.length} bytes, block ${res.blockSize}, overall ${res.overall.toFixed(3)} bits/byte (max 8)`];
    for (let i = 0; i < res.blocks.length; i++) lines.push(`${String(i * res.blockSize).padStart(10)}  ${res.blocks[i].toFixed(3)}${res.blocks[i] >= thr ? '  high (encrypted / compressed?)' : ''}`);
    return lines.join('\n');
  }, [res, bytes.length, thr]);
  const high = res ? Array.from(res.blocks).filter((h) => h >= thr).length : 0;
  useEffect(() => { if (autoRun(bytes)) run(); }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps
  return (
    <ToolCard title="Entropy map" tool={tool}
      desc="Shannon entropy per block (0-8 bits per byte). Encrypted or compressed regions sit near 8; a sudden plateau inside an otherwise structured file marks hidden or appended data."
      actions={(
        <>
          <label className="sa-inline">Block <select className="sa-select sm" value={bs} onChange={(e) => setBs(parseInt(e.target.value, 10))}>
            {[64, 128, 256, 512, 1024, 4096, 16384, 65536].map((v) => <option key={v} value={v}>{v} B</option>)}
          </select></label>
          <button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Compute</button>
        </>
      )}>
      {res && (
        <>
          <div className="sa-detect-line">
            <span>Overall {res.overall.toFixed(3)} bits/byte</span>
            <span>{plural(res.blocks.length, 'block')} of {fmtInt(res.blockSize)} B</span>
            <span>{fmtInt(high)} high-entropy blocks ({thr.toFixed(2)}+, random data in {fmtInt(res.blockSize)} B blocks scores about {(thr + 0.3).toFixed(2)})</span>
          </div>
          <Chart kind="bars" height={150} yMax={8} series={[{ values: res.blocks, color: '#9d7be0', label: 'bits/byte' }]}
            markers={[{ value: thr, color: '#ff6b35' }]}
            xLabel={(i) => `offset ${fmtInt(i * res.blockSize)} (0x${(i * res.blockSize).toString(16)})`} yLabel={`Entropy per block, 0-8 bits/byte (dashed line = ${thr.toFixed(2)})`} />
          <details className="sa-details"><summary>Full block listing</summary><TextResult text={text} filename={`${name}_entropy.txt`} rows={10} /></details>
        </>
      )}
    </ToolCard>
  );
}

/** Everything that runs on raw bytes, in one stack. */
export function RawBytesTools({ bytes, name, showAppended = true }) {
  return (
    <>
      {showAppended && <AppendedDataPanel bytes={bytes} name={name} />}
      <CarvePanel bytes={bytes} name={name} />
      <StringsPanel bytes={bytes} name={name} />
      <EntropyPanel bytes={bytes} name={name} />
    </>
  );
}

/** Image Structure tab: container, PNG repair, metadata, appended, carve, strings, entropy. */
export default function StegoStructurePanel({ bytes, name, onShowImage, hideIhdr = false }) {
  return (
    <div className="sa-stack">
      <ContainerStructure bytes={bytes} name={name} />
      {!hideIhdr && <PngDimensionRepair bytes={bytes} name={name} onShowImage={onShowImage} />}
      <MetadataPanel bytes={bytes} name={name} />
      <RawBytesTools bytes={bytes} name={name} />
    </div>
  );
}

// ---------------------------------------------------------------------------
// Compressed audio / video containers (MP3, Ogg, FLAC, MP4/M4A/MOV, WebM/MKV, AIFF)
// ---------------------------------------------------------------------------
const BIT_LABEL = { private: 'Private bit', padding: 'Padding bit', copyright: 'Copyright bit', original: 'Original bit' };

export function MediaStructurePanel({ bytes, name }) {
  const tool = useTool();
  const [res, setRes] = useState(null);
  const [region, setRegion] = useState(null); // { label, offset, length }
  const [bits, setBits] = useState(null);     // { which, bytes }
  useEffect(() => {
    tool.run(async (p) => { p(0, 1, 'Parsing container'); setRes(await job(bytes, 'media', {}, p)); });
  }, [bytes]); // eslint-disable-line react-hooks/exhaustive-deps

  const showRegion = (r) => setRegion(r);
  const st = res && res.stats;
  return (
    <>
      <ToolCard title="Container structure" tool={tool}
        desc="Every tag, frame, page, block or atom of the container. Rows marked in orange or red are where data is commonly hidden: non-zero padding, private or unknown frames, bytes outside any frame or page, filler boxes with content, attachments, and anything after the end of the stream.">
        {res && res.unrecognised && <p className="sa-muted">No container parser for this format; see Hidden data.</p>}
        {res && !res.unrecognised && (
          <>
            <div className="sa-detect-line">
              <span className="sa-tag">{res.format}</span>
              <span>{plural(res.items.length, 'entry', 'entries')}</span>
              {res.trailing ? <Verdict level="possible">{plural(res.trailing.length, 'byte')} after the end of the stream</Verdict> : (res.endFound ? <Verdict level="clean">Nothing after the end of the stream</Verdict> : null)}
              {res.regions.length > 0 && <Verdict level="possible">{res.regions.length} suspicious region{res.regions.length === 1 ? '' : 's'}</Verdict>}
              {res.badCrc > 0 && <Verdict level="possible">{res.badCrc} page CRC errors</Verdict>}
            </div>
            {res.note && <p className="sa-muted">{res.note}</p>}
            <DataTable maxHeight={340} rowClass={(r) => (r.status !== 'ok' ? 'warn' : '')}
              columns={[
                { key: 'offset', label: 'Offset', mono: true, render: (r) => `${fmtInt(r.offset)} (0x${r.offset.toString(16)})` },
                { key: 'type', label: 'Type', mono: true, render: (r) => <span className="sa-pre-inline">{r.type}</span> },
                { key: 'length', label: 'Length', mono: true, align: 'right', render: (r) => fmtInt(r.length) },
                { key: 'status', label: 'Status', render: (r) => <span className={`sa-status ${r.status}`}>{STATUS_LABEL[r.status] || r.status}</span> },
                { key: 'note', label: 'Details', render: (r) => <span className="sa-wrap">{r.note}</span> },
                { key: 'x', label: '', render: (r) => (r.length > 0 ? <button type="button" className="sa-btn sm" onClick={() => showRegion(r.payload ? { label: `${r.type.trim()} payload`, ...r.payload } : { label: r.type.trim(), offset: r.offset, length: Math.min(r.length, bytes.length - r.offset) })}>Bytes</button> : null) },
              ]}
              rows={res.items} />
          </>
        )}
      </ToolCard>

      {res && res.regions && res.regions.length > 0 && (
        <ToolCard title="Suspicious regions">
          <div className="sa-btn-grid">
            {res.regions.map((r) => <button key={`${r.label}${r.offset}`} type="button" className={`sa-btn ${region && region.offset === r.offset ? 'active' : ''}`} onClick={() => showRegion(r)}>{r.label} - {fmtInt(r.length)} B</button>)}
          </div>
        </ToolCard>
      )}

      {region && (
        <ToolCard title={`${region.label} - offset ${fmtInt(region.offset)}, ${plural(region.length, 'byte')}`} actions={<button type="button" className="sa-btn sm" onClick={() => setRegion(null)}>Close</button>}>
          <BytesResult bytes={bytes.subarray(region.offset, region.offset + region.length)} name={`${name}_${region.offset}`} />
        </ToolCard>
      )}

      {res && res.texts && res.texts.length > 0 && (
        <ToolCard title={`Tags and comments (${res.texts.length})`}>
          <DataTable maxHeight={260}
            columns={[
              { key: 'kind', label: 'Kind', mono: true },
              { key: 'key', label: 'Key', mono: true },
              { key: 'value', label: 'Value', render: (r) => <span className="sa-wrap">{r.value}</span> },
              { key: 'copy', label: '', render: (r) => <CopyButton small text={r.value} /> },
            ]}
            rows={res.texts} />
        </ToolCard>
      )}

      {res && res.trailing && (
        <ToolCard title={`After the end of the stream - offset ${fmtInt(res.trailing.offset)}, ${plural(res.trailing.length, 'byte')}`}>
          <BytesResult bytes={bytes.subarray(res.trailing.offset)} name={`${name}_trailing`} />
        </ToolCard>
      )}

      {st && st.frames > 0 && (
        <ToolCard title="MP3 frame header bits"
          desc="Each MPEG frame header has a private bit, a padding bit, and copyright / original flags. Encoders set them in fixed or predictable patterns; a varying private bit, or a padding pattern that does not follow the bitrate, can carry a hidden bit stream. Extract packs one bit per frame, MSB first.">
          <DataTable maxHeight={240}
            columns={[
              { key: 'k', label: 'Bit' },
              { key: 'n', label: 'Set in', mono: true, render: (r) => `${fmtInt(r.n)} of ${plural(st.frames, 'frame')} (${((r.n / st.frames) * 100).toFixed(1)}%)` },
              { key: 'x', label: '', render: (r) => <button type="button" className="sa-btn sm" onClick={() => setBits({ which: r.which, bytes: mpegHeaderBits(bytes, res.frameOffsets, r.which) })}>Extract as bytes</button> },
            ]}
            rows={[['private', st.private], ['padding', st.padding], ['copyright', st.copyright], ['original', st.original]].map(([which, n]) => ({ which, k: BIT_LABEL[which], n }))} />
          <div className="sa-detect-line sa-mt">
            <span>{st.versions.join(', ')} - {st.sampleRates.join('/')} Hz</span>
            <span>Bitrates: {Object.entries(st.bitrates).map(([k, v]) => `${k} kbps x ${v}`).join(', ')}</span>
            {st.crc > 0 && <span>{st.crc} frames with CRC</span>}
            {st.junkBytes > 0 && <Verdict level="possible">{fmtInt(st.junkBytes)} junk bytes between frames</Verdict>}
          </div>
          {bits && (<><h5 className="sa-h5">{BIT_LABEL[bits.which]} of every frame</h5><BytesResult bytes={bits.bytes} name={`${name}_${bits.which}_bits`} /></>)}
        </ToolCard>
      )}
    </>
  );
}
