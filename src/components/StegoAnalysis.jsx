/**
 * Analyze mode of the Steganography view: picks the workspace for the loaded
 * file from its detected content (image / audio / video / text / file).
 * Tabs come from each workspace's built-ins plus StegoRegistry.
 */

import { SendToMenu } from './shared/index.js';
import React, { useEffect, useMemo, useState } from 'react';
import StegoAnalysisImage from './StegoAnalysisImage.jsx';
import StegoAnalysisAudio from './StegoAnalysisAudio.jsx';
import StegoTextAnalysis from './StegoTextAnalysis.jsx';
import { ContainerStructure, RawBytesTools, MediaStructurePanel, CarvePanel } from './StegoStructurePanel.jsx';
import { mediaCodecs } from '../lib/stegformats/index.js';
import { decodeImageCarrier } from '../lib/steganography/mediaOps.js';
import { TabbedWorkspace, useTool, ToolCard, DataTable, fmtInt, plural } from './StegoShared.jsx';
import { tabsFor } from './StegoRegistry.js';
import { RunEverything, PasswordProvider, libTabFor } from './StegoReport.jsx';
import { decodeToWav } from './stegoAudioDecode.js';
import { MusicWorkspace } from './StegoAudioPanels.jsx';
import { legitInvisibles } from '../lib/stegformats/textLegit.js';
import './StegoAnalysis.css';

/** Structure for files the stego walkers do not parse: File Analyzer identification + hand-off. */
function IdentifiedStructure({ analysis, onOpenInFiles }) {
  const r = analysis.ident;
  const rows = r ? [
    ['Type', r.type], ['Family', r.family], ['MIME', r.mime],
    ['Extensions', (r.extensions || []).filter(Boolean).map((e) => `.${e}`).join(' ')],
    ['Identified by', r.how], ['Details', r.detail], ['Confidence', r.confidence],
    ...(r.mismatch ? [['Extension', typeof r.mismatch === 'string' ? r.mismatch : JSON.stringify(r.mismatch)]] : []),
    ...((r.secondary || []).length ? [['Also matches', r.secondary.map((x) => (typeof x === 'string' ? x : x.type || JSON.stringify(x))).join(', ')]] : []),
    ...((r.warnings || []).map((w) => ['Warning', w])),
  ].filter(([, v]) => v !== undefined && v !== null && v !== '') : [];
  return (
    <>
      <ToolCard title={`File type - ${analysis.format}`}
        desc="Identification from the File Analyzer. The Files view has the full structure for this type (archive listing, document objects, executable sections and more)."
        actions={<SendToMenu getValue={() => new File([analysis.bytes], analysis.name || 'file.bin')} meta={{ name: analysis.name || 'file.bin', type: analysis.mime || 'application/octet-stream' }} targets={['files', 'workbench', 'data']} />}>
        {rows.length ? <DataTable columns={[{ key: 0, label: 'Field', mono: true }, { key: 1, label: 'Value', render: (x) => <span className="sa-wrap">{String(x[1])}</span> }]} rows={rows} /> : <p className="sa-muted">Type not identified.</p>}
      </ToolCard>
      <CarvePanel bytes={analysis.bytes} name={(analysis.name || 'file').replace(/\.[^.]+$/, '')} />
    </>
  );
}

const STEGO_WALKED = /^(PNG|JPEG|GIF|RIFF|WebP|BMP)/;

function FileWorkspace({ analysis, onOpenInFiles }) {
  const base = (analysis.name || 'file').replace(/\.[^.]+$/, '');
  const ctx = { bytes: analysis.bytes, name: base, analysis };
  const tabs = tabsFor('file', [
    { id: 'structure', label: 'Structure', render: () => (STEGO_WALKED.test(analysis.format) ? <ContainerStructure bytes={analysis.bytes} name={base} /> : <IdentifiedStructure analysis={analysis} onOpenInFiles={onOpenInFiles} />) },
    { id: 'raw', label: 'Hidden data', render: () => <RawBytesTools bytes={analysis.bytes} name={base} /> },
    ...libTabFor({ kind: 'file', bytes: analysis.bytes, name: base, format: analysis.format }),
  ], ctx);
  return (
    <div className="sa-workspace">
      {analysis.decodeError && <div className="sa-error">Detected {analysis.format}, but {analysis.decodeError}. Byte-level tools below still work.</div>}
      <TabbedWorkspace tabs={tabs} ctx={ctx} info={`${analysis.format} - ${plural(analysis.bytes.length, 'byte')}`} />
    </div>
  );
}

function VideoWorkspace({ analysis }) {
  const base = (analysis.name || 'video').replace(/\.[^.]+$/, '');
  const tool = useTool();
  const [wav, setWav] = useState(null);
  const [decodeErr, setDecodeErr] = useState(null);
  // Object URL created and revoked by the same effect (StrictMode-safe: a memoised
  // URL would be revoked by the first cleanup and the preview would 404).
  const [url, setUrl] = useState(null);
  useEffect(() => {
    const u = URL.createObjectURL(new Blob([analysis.bytes], { type: analysis.mime || 'video/mp4' }));
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [analysis]);
  const codecs = useMemo(() => { try { return mediaCodecs(analysis.bytes); } catch (e) { return { audio: [], video: [] }; } }, [analysis]);
  useEffect(() => {
    let alive = true;
    setWav(null); setDecodeErr(null);
    const b = analysis.bytes;
    decodeToWav(b.buffer.slice(b.byteOffset, b.byteOffset + b.length))
      .then((w) => { if (alive) setWav(w); })
      .catch(() => {
        if (!alive) return;
        setDecodeErr(codecs.audio.length
          ? `The container's audio track uses ${codecs.audio.join(', ')}, which this browser cannot decode. Structure and hidden-data tools still work; try another browser for the audio analysis.`
          : 'The container has no audio track this tool can find.');
      });
    return () => { alive = false; };
  }, [analysis]); // eslint-disable-line react-hooks/exhaustive-deps
  const ctx = { bytes: analysis.bytes, name: base, analysis };
  const tabs = tabsFor('video', [
    { id: 'structure', label: 'Structure', render: () => <MediaStructurePanel bytes={analysis.bytes} name={base} /> },
    {
      id: 'audio', label: 'Audio track', render: () => (
        <ToolCard title="Audio track" tool={tool}>
          {wav && <StegoAnalysisAudio wavBytes={wav} fileBytes={analysis.bytes} fileName={`${base}_audio`} lossy format={`${analysis.format} audio track`} embedded />}
          {!wav && !decodeErr && <p className="sa-muted">Decoding the audio track...</p>}
          {decodeErr && <div className="sa-note">{decodeErr}</div>}
        </ToolCard>
      ),
    },
    { id: 'raw', label: 'Hidden data', render: () => <RawBytesTools bytes={analysis.bytes} name={base} /> },
    { id: 'preview', label: 'Preview', render: () => <VideoPreview url={url} codecs={codecs} /> },
    ...libTabFor({ kind: 'video', bytes: analysis.bytes, name: base, format: analysis.format, wavBytes: wav }),
  ], ctx);
  return (
    <div className="sa-workspace">
      <TabbedWorkspace tabs={tabs} ctx={ctx} info={`${analysis.format} - ${plural(analysis.bytes.length, 'byte')}`} />
    </div>
  );
}

function VideoPreview({ url, codecs }) {
  const [err, setErr] = useState(false);
  useEffect(() => setErr(false), [url]);
  return (
    <>
      {url && <video className="sa-video" src={url} controls preload="metadata" onError={() => setErr(true)} />}
      {codecs.video.length > 0 && <p className="sa-muted sa-small">Video codec: {codecs.video.join(', ')}{codecs.audio.length ? ` - audio: ${codecs.audio.join(', ')}` : ''}</p>}
      {err && <div className="sa-note">This browser cannot play this video{codecs.video.length ? ` (${codecs.video.join(', ')})` : ''}. The analysis tabs still work.</div>}
    </>
  );
}

export default function StegoAnalysis({ analysis, version, onOpenInFiles }) {
  const img = useMemo(() => {
    if (analysis.kind !== 'image' || !analysis.carrier) return null;
    try { return decodeImageCarrier(analysis.carrier); } catch (e) { return null; }
  }, [analysis]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const reportCtx = useMemo(() => ({
    kind: (analysis.kind === 'image' && !img) || analysis.kind === 'midi' || analysis.kind === 'tracker' ? 'file' : analysis.kind, format: analysis.format, bytes: analysis.bytes,
    name: (analysis.name || 'file').replace(/\.[^.]+$/, ''), fileName: analysis.name, img, wavBytes: analysis.wavBytes, text: analysis.text != null ? legitInvisibles(analysis.text).residual : null, lossy: analysis.lossy, coverage: analysis.coverage, openAt: analysis.openAt, file: analysis.file,
  }), [analysis, img]);
  return (
    <div className={drawerOpen ? 'sa-with-drawer' : ''}>
      <RunEverything key={`r${version}`} ctx={reportCtx} onDrawer={setDrawerOpen} />
      <Workspace analysis={analysis} version={version} img={img} onOpenInFiles={onOpenInFiles} />
    </div>
  );
}

function Workspace({ analysis, version, img, onOpenInFiles }) {

  if (analysis.kind === 'image' && img) {
    return <StegoAnalysisImage key={version} img={img} carrier={analysis.carrier} fileBytes={analysis.bytes} fileName={analysis.name} analysis={analysis} />;
  }
  if (analysis.kind === 'audio') {
    return <StegoAnalysisAudio key={`${version}:${analysis.windowN || 0}`} wavBytes={analysis.wavBytes || null} carrier={analysis.carrier} fileBytes={analysis.bytes} fileName={analysis.name}
      lossy={analysis.lossy} format={analysis.format} decodeError={analysis.decodeError} analysis={analysis} />;
  }
  if (analysis.kind === 'video') return <VideoWorkspace key={version} analysis={analysis} />;
  if (analysis.kind === 'text') return <StegoTextAnalysis key={version} analysis={analysis} />;
  if (analysis.kind === 'midi' || analysis.kind === 'tracker') return <MusicWorkspace key={version} analysis={analysis} />;
  return <FileWorkspace key={version} analysis={analysis} onOpenInFiles={onOpenInFiles} />;
}
