// Input / Output panels and the run status row of the Linear workbench.
// Values are strings or pipeline bytes values ({ kind:'bytes', bytes }); the
// panels keep bytes exact (hexdump / hex / text / Base64 views, Save writes the
// exact bytes) and text exact (Save writes the text as text).
import React, { useMemo, useState } from 'react';
import { Copy, Check, Download, Upload, X, AlertTriangle, Loader2, FileDown, Link2, WrapText, ClipboardPaste } from 'lucide-react';
import {
  isBytesValue, makeBytesValue, hexdump, bytesToHex, bytesToBase64, utf8Decode, utf8DecodeStrict,
  detectBytesType, textAsEncodedBytes, stepLabel, READ_AS_HEX_NOTE,
} from '../lib/pipeline/pipeline.js';
import IdentifyChip from './IdentifyChip.jsx';
import SendToMenu from './shared/SendToMenu.jsx';
import './PipelineIO.css';

const PREVIEW_CHARS = 256 * 1024; // text longer than this is previewed, never put whole into the DOM
const PREVIEW_BYTES = 64 * 1024; // views render at most 64 KiB of a bytes value; Save writes all bytes, Copy copies what is shown
const fmtInt = (n) => Number(n).toLocaleString('en-US');

function sizeLabel(n) {
  return `${fmtInt(n)} byte${n === 1 ? '' : 's'}`;
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand('copy'); } catch { ok = false; }
    document.body.removeChild(ta);
    return ok;
  }
}

function useCopied() {
  const [copied, setCopied] = useState(false);
  const run = async (text) => {
    if (await copyText(text)) { setCopied(true); setTimeout(() => setCopied(false), 1500); }
  };
  return [copied, run];
}

/** Text shown for a bytes value in the given view. */
function bytesView(bytes, view) {
  const shown = bytes.length > PREVIEW_BYTES ? bytes.subarray(0, PREVIEW_BYTES) : bytes;
  switch (view) {
    case 'hex': return bytesToHex(shown);
    case 'text': return utf8Decode(shown);
    case 'base64': return bytesToBase64(shown);
    case 'hexdump':
    default: return hexdump(shown);
  }
}

const VIEWS = [['hexdump', 'Hexdump'], ['hex', 'Hex'], ['text', 'Text'], ['base64', 'Base64']];

// Bidi controls, zero-width / invisible format characters and C0/C1 controls
// (tab, newline and carriage return excepted). Large amounts make the browser's
// text layout very slow, so such text is shown escaped unless Raw is chosen.
const CONTROL_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2069\u206a-\u206f\ufeff\ufff9-\ufffb]/g;
const RAW_CONTROL_CAP = 16 * 1024; // raw view of control-heavy text: at most this many characters

function countControls(s) {
  const m = s.length > 1 << 20 ? s.slice(0, 1 << 20).match(CONTROL_RE) : s.match(CONTROL_RE);
  return m ? m.length : 0;
}

const CONTROL_NAMES = { 0x200b: 'ZWSP', 0x200c: 'ZWNJ', 0x200d: 'ZWJ', 0x200e: 'LRM', 0x200f: 'RLM', 0x202a: 'LRE', 0x202b: 'RLE', 0x202c: 'PDF', 0x202d: 'LRO', 0x202e: 'RLO', 0x2060: 'WJ', 0x2066: 'LRI', 0x2067: 'RLI', 0x2068: 'FSI', 0x2069: 'PDI', 0x061c: 'ALM', 0xfeff: 'BOM' };

/** Control characters made visible: C0 as control pictures, others as [NAME] / [U+XXXX]. */
function escapeControls(s) {
  return s.replace(CONTROL_RE, (c) => {
    const n = c.charCodeAt(0);
    if (n < 0x20) return String.fromCharCode(0x2400 + n);
    if (n === 0x7f) return '\u2421';
    return `[${CONTROL_NAMES[n] || `U+${n.toString(16).toUpperCase().padStart(4, '0')}`}]`;
  });
}

/** Control characters in long text, or many of them: slow to lay out raw. */
const controlHeavy = (n, len) => n > 0 && (len > 4096 || n > 256);

function ViewToggle({ view, onChange }) {
  return (
    <div className="pio-toggle" role="tablist" aria-label="Output view">
      {VIEWS.map(([k, label]) => (
        <button key={k} type="button" className={view === k ? 'active' : ''} onClick={() => onChange(k)} role="tab" aria-selected={view === k}>{label}</button>
      ))}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------
export function InputPanel({ value, fileInfo, onChange, onFile, onClear, mode = 'text', onModeChange, modeError, readAsHex = false, onIdentifySuggest = null }) {
  const [copied, copy] = useCopied();
  const [dragOver, setDragOver] = useState(false);
  const isBytes = isBytesValue(value);
  const type = useMemo(() => (isBytes ? detectBytesType(value.bytes) : null), [value, isBytes]);
  // An uploaded text file is kept as its exact bytes; it is shown (and can be
  // edited) as text. Binary files are shown as a hexdump.
  const asText = useMemo(() => (isBytes && value.text ? utf8DecodeStrict(value.bytes) : null), [value, isBytes]);
  const bigText = asText !== null && asText.length > PREVIEW_CHARS;
  const editable = (!isBytes || asText !== null) && !bigText;
  const shown = useMemo(() => (isBytes ? (asText !== null ? (bigText ? asText.slice(0, PREVIEW_CHARS) : asText) : bytesView(value.bytes, 'hexdump')) : value), [value, isBytes, asText, bigText]);
  const meta = isBytes
    ? `${sizeLabel(value.bytes.length)}${type ? ` - ${type.label}` : asText !== null ? ' - text' : ''}`
    : value ? `${fmtInt(value.length)} characters` : '';

  const dropProps = {
    onDragOver: (e) => { e.preventDefault(); setDragOver(true); },
    onDragLeave: (e) => { e.preventDefault(); setDragOver(false); },
    onDrop: (e) => { e.preventDefault(); setDragOver(false); if (e.dataTransfer.files && e.dataTransfer.files[0]) onFile(e.dataTransfer.files[0]); },
  };

  return (
    <div className="io-section pio-section">
      <div className="io-header pio-header">
        <span className="pio-title">Input</span>
        <span className="pio-meta" title={meta}>{meta}</span>
        <div className="pio-actions">
          {onIdentifySuggest && <IdentifyChip value={value} onSuggest={onIdentifySuggest} />}
          <SendToMenu getValue={() => value} meta={{ name: (fileInfo && fileInfo.name) || (isBytes && value.name) || 'input.bin' }} targets={['files', 'data', 'steganography']} disabled={!isBytes && !value} />
          {isBytes ? (
            <span className="pio-mode-file" title="An uploaded file is used as its exact bytes">File</span>
          ) : onModeChange && (
            <div className="pio-toggle" role="radiogroup" aria-label="Input is">
              {[['text', 'Text'], ['hex', 'Hex'], ['base64', 'Base64']].map(([k, l]) => (
                <button key={k} type="button" role="radio" aria-checked={mode === k} className={mode === k ? 'active' : ''} onClick={() => onModeChange(k)} title={`Input is ${l}`}>{l}</button>
              ))}
            </div>
          )}
          <button type="button" className="pio-btn pio-phone-only" title="Paste from the clipboard" onClick={async () => { try { const t = await navigator.clipboard.readText(); if (t) onChange(t); } catch { /* clipboard not available: the field itself still takes a paste */ } }}>
            <ClipboardPaste size={13} /> Paste
          </button>
          <label className="pio-btn" title="Load a file as input">
            <input type="file" style={{ display: 'none' }} onChange={(e) => { if (e.target.files[0]) onFile(e.target.files[0]); e.target.value = ''; }} />
            <Upload size={13} /> Open file
          </label>
          <button type="button" className="pio-btn" onClick={() => copy(shown)} disabled={!shown} title="Copy what is shown">
            {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? 'Copied' : 'Copy'}
          </button>
          <button type="button" className="pio-btn" onClick={onClear} disabled={!isBytes && !value} title="Clear the input">
            <X size={13} /> Clear
          </button>
        </div>
      </div>
      <div className="io-content pio-body">
        {modeError && <div className="pio-filebar pio-bad">{modeError}</div>}
        {readAsHex && onModeChange && (
          <div className="pio-filebar pio-chip-row">
            <button type="button" className="pio-chip" onClick={() => onModeChange('text')}>
              Read as hex - use as text?
            </button>
          </div>
        )}
        {isBytes && (
          <div className="pio-filebar">
            <span>{(fileInfo && fileInfo.name) || value.name || 'binary input'}</span>
            {asText === null && value.bytes.length > PREVIEW_BYTES && <span className="pio-faint">preview: first {sizeLabel(PREVIEW_BYTES)}</span>}
          </div>
        )}
        <textarea
          className={`io-textarea pio-textarea ${dragOver ? 'pio-drag' : ''}`}
          value={shown}
          onChange={editable ? (e) => onChange(e.target.value) : undefined}
          readOnly={!editable}
          onPaste={(e) => {
            // A huge paste goes straight to the input (as a text file), never into the box.
            const t = e.clipboardData && e.clipboardData.getData('text/plain');
            if (editable && t && t.length > 1024 * 1024) { e.preventDefault(); onChange(t); }
          }}
          placeholder="Enter text, open a file or drop one here"
          spellCheck={false}
          autoComplete="off"
          autoCorrect="off"
          wrap="off"
          {...dropProps}
        />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------
export function OutputPanel({ value, failed, lastGood, stale = '', checkFailed = false }) {
  const [view, setView] = useState('hexdump');
  const [copied, copy] = useCopied();
  const isBytes = isBytesValue(value);
  const type = useMemo(() => (isBytes ? detectBytesType(value.bytes) : null), [value, isBytes]);
  const longText = !isBytes && typeof value === 'string' && value.length > PREVIEW_CHARS;
  // Image results (image ops return PNG bytes) are previewed as a picture.
  const isImage = isBytes && (/^image\//.test(value.mime || '') || !!(type && /^image\//.test(type.mime || '')));
  const [imageUrl, setImageUrl] = useState('');
  React.useEffect(() => {
    if (!isImage) { setImageUrl(''); return undefined; }
    const url = URL.createObjectURL(new Blob([value.bytes], { type: value.mime || (type && type.mime) || 'image/png' }));
    setImageUrl(url);
    return () => URL.revokeObjectURL(url);
  }, [value, isImage]); // eslint-disable-line react-hooks/exhaustive-deps
  // Copy takes the plain content of the view (the hexdump view copies plain hex).
  const copyText = useMemo(() => (isBytes ? bytesView(value.bytes, view === 'hexdump' ? 'hex' : view) : null), [value, isBytes, view]);
  const plain = useMemo(() => (isBytes ? bytesView(value.bytes, view) : longText ? value.slice(0, PREVIEW_CHARS) : (value || '')), [value, isBytes, view, longText]);
  // Bidi / zero-width heavy text: escaped by default (raw layout can block the page).
  // null = automatic: escaped for heavy text, raw for a few control characters.
  const [rawChoice, setRaw] = useState(null);
  const controls = useMemo(() => ((!isBytes || view === 'text') && typeof plain === 'string' ? countControls(plain) : 0), [plain, isBytes, view]);
  const heavy = controlHeavy(controls, plain.length);
  const hasControls = controls > 0; // the Escaped / Raw choice is offered whenever such characters are present
  const raw = rawChoice === null ? !heavy : rawChoice;
  const shown = useMemo(() => (!hasControls ? plain : raw ? plain.slice(0, RAW_CONTROL_CAP) : escapeControls(plain)), [plain, hasControls, raw]);
  const encoded = useMemo(() => (!isBytes && typeof value === 'string' && value.length < 64 * 1024 * 1024 ? textAsEncodedBytes(value) : null), [value, isBytes]);

  let title = 'Output';
  if (failed) title = lastGood ? `Output after ${stepLabel(lastGood.path, lastGood.opName)}` : 'Output';
  const meta = isBytes
    ? `${sizeLabel(value.bytes.length)}${type ? ` - ${type.label}` : ' - binary'}`
    : value ? `${fmtInt(value.length)} characters` : '';

  const save = () => {
    const stamp = Date.now();
    if (isBytes) {
      saveBlob(new Blob([value.bytes], { type: (type && type.mime) || 'application/octet-stream' }), `output_${stamp}.${(type && type.ext) || 'bin'}`);
    } else {
      saveBlob(new Blob([value || ''], { type: 'text/plain;charset=utf-8' }), `output_${stamp}.txt`);
    }
  };
  const saveDecoded = () => {
    if (!encoded) return;
    const t = detectBytesType(encoded.bytes);
    saveBlob(new Blob([encoded.bytes], { type: 'application/octet-stream' }), `output_${Date.now()}.${(t && t.ext) || 'bin'}`);
  };

  const empty = isBytes ? false : !value;
  // Long single-line values wrap by default (never clipped); the hexdump keeps its columns.
  const [wrapOn, setWrapOn] = useState(() => { try { return localStorage.getItem('cipher-output-wrap') !== '0'; } catch { return true; } });
  const toggleWrap = () => setWrapOn((w) => { try { localStorage.setItem('cipher-output-wrap', w ? '0' : '1'); } catch { /* ignore */ } return !w; });
  const wrapNow = wrapOn && !(isBytes && view === 'hexdump');
  return (
    <div className={`io-section pio-section ${failed ? 'pio-partial' : checkFailed ? 'pio-checkfail' : ''} ${stale ? 'pio-stale' : ''}`}>
      <div className="io-header pio-header">
        <span className="pio-title" title={title}>{title}</span>
        {stale && <span className="pio-stale-tag" role="status">{stale}</span>}
        {checkFailed && !failed && <span className="pio-checkfail-tag" role="status"><AlertTriangle size={13} /> check failed</span>}
        <span className="pio-meta" title={meta}>{meta}</span>
        <div className="pio-actions">
          <SendToMenu getValue={() => value} meta={{ name: 'output.bin' }} targets={['files', 'data', 'steganography']} disabled={empty || failed} />
          <button type="button" className={`pio-btn${wrapOn ? ' active' : ''}`} onClick={toggleWrap} aria-pressed={wrapOn} title={wrapOn ? 'Long lines wrap - click to keep one line per line' : 'Wrap long lines'}>
            <WrapText size={13} /> Wrap
          </button>
          <button type="button" className="pio-btn" onClick={save} disabled={empty || failed} title={failed ? 'The run failed - this is not the result, so there is nothing to save' : isBytes ? 'Save the exact bytes' : 'Save the text as shown'}>
            <Download size={13} /> Save
          </button>
          {encoded && (
            <button type="button" className="pio-btn" onClick={saveDecoded} aria-label="Save as bytes" title={`Decode the ${encoded.format} text and save the ${sizeLabel(encoded.bytes.length)}`}>
              <FileDown size={13} /> Save as bytes ({encoded.format})
            </button>
          )}
          <button type="button" className="pio-btn" data-copy-output onClick={() => copy(isBytes ? copyText : plain)} disabled={!shown} title={isBytes ? `Copy the ${view === 'base64' ? 'Base64' : view === 'text' ? 'text' : 'hex'} content` : 'Copy what is shown'}>
            {copied ? <Check size={13} /> : <Copy size={13} />} {copied ? 'Copied' : 'Copy'}
          </button>
          {isBytes && view === 'hexdump' && (
            <button type="button" className="pio-btn" onClick={() => copy(shown)} title="Copy the hexdump with offsets and the ASCII column">
              <Copy size={13} /> Copy as hexdump
            </button>
          )}
        </div>
      </div>
      <div className="io-content pio-body">
        {imageUrl && (
          <div className="pio-image-preview"><img src={imageUrl} alt="Output image" /></div>
        )}
        {isBytes && (
          <div className="pio-filebar pio-viewbar">
            <ViewToggle view={view} onChange={setView} />
            {value.bytes.length > PREVIEW_BYTES && <span className="pio-faint">preview: first {sizeLabel(PREVIEW_BYTES)}; Save writes all {sizeLabel(value.bytes.length)}</span>}
          </div>
        )}
        {longText && (
          <div className="pio-filebar"><span className="pio-faint">preview: first {fmtInt(PREVIEW_CHARS)} of {fmtInt(value.length)} characters; Save writes all of it</span></div>
        )}
        {hasControls && (
          <div className="pio-filebar pio-viewbar">
            <div className="pio-toggle" role="radiogroup" aria-label="Control characters">
              <button type="button" role="radio" aria-checked={!raw} className={!raw ? 'active' : ''} onClick={() => setRaw(false)}>Escaped</button>
              <button type="button" role="radio" aria-checked={raw} className={raw ? 'active' : ''} onClick={() => setRaw(true)}>Raw</button>
            </div>
            <span className="pio-faint">{fmtInt(controls)} control characters{raw && plain.length > RAW_CONTROL_CAP ? `; raw: first ${fmtInt(RAW_CONTROL_CAP)} characters` : ''}</span>
          </div>
        )}
        <textarea
          className="io-textarea pio-textarea"
          value={shown}
          readOnly
          placeholder="Output appears here"
          spellCheck={false}
          wrap={wrapNow ? 'soft' : 'off'}
          style={wrapNow ? { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' } : undefined}
        />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Run status: recipe size, busy state with Cancel, failing step, notes
// ---------------------------------------------------------------------------
// Notes shown in the notice line (check results and the read-as-hex chip have their own place).
const plainNote = (n) => !/^check failed/.test(n.text) && n.text !== READ_AS_HEX_NOTE;

export function RunStatus({ plan, busy, progress, stillRunning, onCancel, error, notes, notice, cancelled, onShare, onFix, onLocate }) {
  const [showDetails, setShowDetails] = useState(false);
  const parts = [];
  const head = plan && plan.topLevel ? `${fmtInt(plan.topLevel)} step${plan.topLevel === 1 ? '' : 's'}` : '';
  if (plan && plan.topLevel) {
    parts.push(`${fmtInt(plan.topLevel)} step${plan.topLevel === 1 ? '' : 's'}`);
    if (plan.operations !== plan.topLevel) parts.push(`${fmtInt(plan.operations)} operations`);
    if (plan.iterations || !plan.iterationsKnown) {
      parts.push(plan.iterationsKnown ? `${fmtInt(plan.iterations)} loop iterations` : 'loop iterations depend on the input');
    }
    if (plan.opRunsKnown && plan.opRuns !== plan.operations) parts.push(`${fmtInt(plan.opRuns)} operation runs`);
  }
  const progressText = busy && stillRunning
    ? `Still running (${stillRunning.seconds} s)${stillRunning.opName ? ` - ${stillRunning.opName}` : ''}`
    : busy && progress && progress.bytesTotal
    ? `Running - ${progress.opName || 'operation'}, ${Math.floor((100 * progress.bytesDone) / progress.bytesTotal)}% of ${sizeLabel(progress.bytesTotal)}`
    : busy && progress && Number.isFinite(progress.done)
      ? `Running - ${fmtInt(progress.done)}${progress.total ? ` of ${fmtInt(progress.total)}` : ''} operation runs${progress.opName ? `, ${progress.opName}` : ''}`
      : busy && progress && progress.opName ? `Running - ${progress.opName}`
      : busy ? 'Running' : '';

  return (
    <>
      {(parts.length > 0 || busy) && (
        <div className="pio-runbar">
          <span className="pio-faint" title={parts.join(', ')}>{head}</span>
          {onShare && !busy && <button type="button" className="pio-btn" onClick={onShare} title="Copy a link with this recipe (no input, no secret values)"><Link2 size={13} /> Copy link</button>}
          {busy && (
            <span className="pio-busy">
              <Loader2 size={13} className="pio-spin" /> {progressText}
              <button type="button" className="pio-btn" onClick={onCancel}><X size={13} /> Cancel</button>
            </span>
          )}
        </div>
      )}
      {notice && (
        <div className="pio-notice"><AlertTriangle size={14} /> <span>{notice}</span></div>
      )}
      {cancelled && !busy && (
        <div className="pio-notice"><AlertTriangle size={14} /> <span>Run canceled</span></div>
      )}
      {error && (
        <div className="error-message pio-error" role="alert">
          <div className="pio-error-line">
            <AlertTriangle size={14} />
            <span><strong>{stepLabel(error.path, error.opName)} failed:</strong> {error.message}</span>
            {error.details && error.details !== error.message && (
              <button type="button" className="pio-link" onClick={() => setShowDetails(!showDetails)}>{showDetails ? 'Hide details' : 'Details'}</button>
            )}
            {onLocate && (
              <button type="button" className="pio-link" onClick={onLocate} title="Select and show the failing node">Show node</button>
            )}
            {onFix && (error.fixes || (error.fix ? [error.fix] : [])).map((f) => (
              <button key={`${f.param}:${f.value}`} type="button" className="pio-btn" onClick={() => onFix(f, error.path)}>{f.label}</button>
            ))}
          </div>
          {showDetails && error.details && <pre className="pio-details">{error.details}</pre>}
        </div>
      )}
      {notes && notes.filter((n) => /^check failed/.test(n.text)).map((n, i) => (
        <div key={`chk${i}`} className="pio-check" role="status">
          <AlertTriangle size={14} />
          <span><strong>{stepLabel(n.path, n.opName)}: check failed</strong> - {n.text.replace(/^check failed:\s*/, '')}</span>
        </div>
      ))}
      {notes && notes.filter(plainNote).length > 0 && (
        <div className="pio-notice">
          <AlertTriangle size={14} />
          <span>{notes.filter(plainNote).slice(0, 3).map((n) => `${stepLabel(n.path, n.opName)}: ${n.text}`).join('; ')}{notes.filter(plainNote).length > 3 ? '; more notes' : ''}</span>
        </div>
      )}
    </>
  );
}

/** Read a File into a pipeline input: always its exact bytes (text files are flagged as text). */
export function readFileAsInput(file) {
  return file.arrayBuffer().then((buf) => {
    const bytes = new Uint8Array(buf);
    const mime = file.type || '';
    const binaryMime = mime === 'application/pdf' || (mime.startsWith('image/') && mime !== 'image/svg+xml');
    const text = !binaryMime && bytes.length > 0 && !bytes.includes(0) && utf8DecodeStrict(bytes) !== null;
    return makeBytesValue(bytes, { mime: mime || (text ? 'text/plain' : 'application/octet-stream'), name: file.name, text });
  });
}
