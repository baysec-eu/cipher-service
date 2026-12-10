/**
 * Media Steganography
 *
 * Real, in-browser hide/extract across three carrier kinds:
 *   - Image (PNG/JPEG/WebP/BMP/GIF): decoded via the canvas (getImageData) into
 *     the "SIMG1:" raw-RGBA carrier the steg ops need, embedded, then rebuilt
 *     into a lossless PNG for download. This is the fix for "steg on a real
 *     image fails" - decoding needs a canvas, which only the browser has.
 *   - Audio (WAV, or anything decodable via Web Audio re-encoded to 16-bit WAV):
 *     LSB embed over the PCM samples.
 *   - Any file / binary: carrier-agnostic appended-data (payload hidden after
 *     the container EOF) - works on PDFs, executables, archives, video
 *     containers, anything. Large files allowed (no cap).
 *
 * A third mode, Analyze, opens an analyst workspace (StegoAnalysis.jsx) for the
 * loaded carrier: bit planes, filters, LSB extraction, statistical detection,
 * structure / metadata tools for images; waveform, spectrogram, LSB and tone
 * decoders for audio; strings / entropy / carving for any file. The raw upload
 * bytes are kept (fileBytesRef) so structure tools see the original file.
 *
 * The payload can be AES-GCM + password encrypted before embedding (reusing the
 * app's password_encrypt / password_decrypt ops).
 */

import { useActiveKeydown, useViewShortcuts, SendToMenu, CopySaveSend } from './shared/index.js';
import React, { useState, useCallback, useRef, useEffect } from 'react';
import { Upload, Download, Copy, Check, Image as ImageIcon, Music, FileLock2, AlertTriangle, CheckCircle, Shield, FileSearch } from 'lucide-react';
import StegoAnalysis from './StegoAnalysis.jsx';
import { detectContentKind, aiffToWav, imageDims } from '../lib/stegformats/index.js';
import { audioHead } from '../lib/stegformats/wav.js';
import { registerFile } from './stegoBytesClient.js';
import { isTextLike } from '../lib/stegformats/sniff.js';
import { decodeToWav } from './stegoAudioDecode.js';
import {
  IMAGE_TECHNIQUES,
  encodeImageCarrier,
  decodeImageCarrier,
  encodeAudioCarrier,
  decodeAudioCarrier,
  stegEmbedImage,
  stegExtractImage,
  stegEmbedAudio,
  stegExtractAudio,
  stegAnalyzeCapacity,
} from '../lib/steganography/mediaOps.js';
import { appendEmbedBytes, appendExtractBytes } from '../lib/steganography/appendedData.js';
import { applyOperation } from '../lib/index.js';
import { decryptString } from '../lib/crypto.js';
import { decodeImageBytes, toRGBA, encodePng, sniffFormat, setPixelBudget } from '../lib/stegpixel/imageDecode.js';
import { PasswordProvider, plural, workerCall } from './StegoReport.jsx';
import { StegMobileContext } from './StegoShared.jsx';
import { framePayload, unframePayload, FRAME_OVERHEAD } from '../lib/stegformats/capacity.js';
// Experimental techniques: ids, labels and the measured envelope only; their code (experimental.js) loads in the worker when used.
import { ROBUST_ENVELOPE, ROBUST_PROFILE_OF, EXPERIMENTAL_LABELS, EXPERIMENTAL_TIPS, isExperimental, EXPERIMENTAL_DAMAGED } from '../lib/steganography/experimentalInfo.js';
const ROBUST_TECHNIQUES = ROBUST_PROFILE_OF;
/** Audio Embed capacity (bytes of secret): 1 bit per left-channel sample after the first 1000 frames, minus headers. */
function audioCapacity(carrier) {
  try {
    const w = decodeAudioCarrier(carrier); const b = w instanceof Uint8Array ? w : new Uint8Array(w);
    const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
    let o = 12, block = 0, data = 0;
    while (o + 8 <= b.length) { const id = String.fromCharCode(b[o], b[o + 1], b[o + 2], b[o + 3]); const sz = dv.getUint32(o + 4, true); if (id === 'fmt ') block = dv.getUint16(o + 20, true); if (id === 'data') { data = Math.min(sz, b.length - o - 8); break; } o += 8 + sz + (sz & 1); }
    if (!block) return null;
    return Math.max(0, Math.floor((data / block - 1000 - 32) / 8) - FRAME_OVERHEAD);
  } catch (e) { return null; }
}
const firstDiff = (a, b) => { let i = 0; while (i < a.length && i < b.length && a[i] === b[i]) i++; return i; };
import './MediaSteganography.css';

// --- canvas / audio helpers ------------------------------------------------
const PX_DECODE = import.meta.glob('../lib/stegpixel/imageDecode.js');
/** Lenient decode (stegpixel) for images the browser refuses; null when unavailable or unreadable. */
async function lenientImageCarrier(bytes) {
  const l = PX_DECODE['../lib/stegpixel/imageDecode.js'];
  if (!l) return null;
  try {
    const m = await l();
    const img = m.decodeImageBytes(bytes);
    const rgba = m.toRGBA(img);
    return { carrier: encodeImageCarrier(img.width, img.height, rgba instanceof Uint8ClampedArray ? rgba : new Uint8ClampedArray(rgba.buffer, rgba.byteOffset, rgba.length)), width: img.width, height: img.height };
  } catch (e) { return null; }
}

async function imageFileToCarrier(file) {
  // Lossless formats are decoded exactly (no canvas): a canvas premultiplies alpha and zeroes the
  // colour of fully transparent pixels, which destroys data embedded there.
  try {
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (/^(png|bmp|gif|tiff)$/.test(sniffFormat(bytes) || '')) {
      const img = decodeImageBytes(bytes);
      const rgba = toRGBA(img);
      const data = rgba instanceof Uint8ClampedArray ? rgba : new Uint8ClampedArray(rgba.buffer, rgba.byteOffset, rgba.length);
      return { carrier: encodeImageCarrier(img.width, img.height, data), width: img.width, height: img.height, thumb: URL.createObjectURL(new Blob([bytes], { type: 'image/png' })) };
    }
  } catch (e) { /* fall back to the browser decoder */ }
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement('canvas');
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.drawImage(bitmap, 0, 0);
  if (typeof bitmap.close === 'function') bitmap.close();
  const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
  return {
    carrier: encodeImageCarrier(canvas.width, canvas.height, imgData.data),
    width: canvas.width,
    height: canvas.height,
    thumb: canvas.toDataURL('image/png'),
  };
}

function carrierToCanvas(carrier) {
  const { data, width, height } = decodeImageCarrier(carrier);
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.putImageData(new ImageData(new Uint8ClampedArray(data), width, height), 0, 0);
  return canvas;
}

function carrierToPngBlob(carrier) {
  // Exact PNG encoder (straight alpha): RGB under alpha 0 is kept byte for byte.
  const { data, width, height } = decodeImageCarrier(carrier);
  const u8 = data instanceof Uint8Array ? data : new Uint8Array(data.buffer, data.byteOffset, data.length);
  return Promise.resolve(new Blob([encodePng(width, height, u8, 4)], { type: 'image/png' }));
}

function isWav(bytes) {
  return bytes.length > 12 && bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46
    && bytes[8] === 0x57 && bytes[9] === 0x41 && bytes[10] === 0x56 && bytes[11] === 0x45;
}

async function audioFileToCarrier(file) {
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  if (isWav(bytes)) {
    return { carrier: encodeAudioCarrier(bytes), reencoded: false };
  }
  // AIFF / AIFF-C (uncompressed, any bit depth incl. 24-bit): converted sample-exact, not through the browser decoder.
  if (bytes.length > 12 && String.fromCharCode(...bytes.subarray(0, 4)) === 'FORM' && /^AIF[FC]$/.test(String.fromCharCode(...bytes.subarray(8, 12)))) {
    try { return { carrier: encodeAudioCarrier(aiffToWav(bytes)), reencoded: false, fromAiff: true }; } catch (e) { /* compressed AIFF-C: browser decoder below */ }
  }
  // Non-WAV: decode via Web Audio and re-encode to 16-bit WAV.
  return { carrier: encodeAudioCarrier(await decodeToWav(buf)), reencoded: true };
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

const enc = new TextEncoder();
const dec = new TextDecoder();

// --- secret payload container ----------------------------------------------
// Secrets can be plain text OR an arbitrary file. A file secret is wrapped in a
// self-describing container so extraction can rebuild the original filename /
// mime and hand back byte-identical contents:
//   "STGF1:" + base64( u16le metaLen + utf8(JSON {name,mime}) + raw file bytes )
// A text secret is embedded as-is (the simple case), and extraction treats any
// string without the STGF1 prefix as text.
const FILE_PFX = 'STGF1:';

function bytesToBase64(bytes) {
  let bin = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  return btoa(bin);
}
function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Build the string that actually gets embedded (ASCII for file payloads, so it
// survives any text-based stego path byte-for-byte).
function buildPayloadString(message, secret) {
  if (!secret) return message;
  const meta = enc.encode(JSON.stringify({ name: secret.name, mime: secret.mime || 'application/octet-stream' }));
  const container = new Uint8Array(2 + meta.length + secret.bytes.length);
  container[0] = meta.length & 0xff;
  container[1] = (meta.length >> 8) & 0xff;
  container.set(meta, 2);
  container.set(secret.bytes, 2 + meta.length);
  return FILE_PFX + bytesToBase64(container);
}

// Parse an extracted string into either a file payload or plain text.
function parseExtracted(str) {
  if (typeof str === 'string' && str.startsWith(FILE_PFX)) {
    const container = base64ToBytes(str.slice(FILE_PFX.length));
    const metaLen = container[0] | (container[1] << 8);
    const meta = JSON.parse(dec.decode(container.subarray(2, 2 + metaLen)));
    const bytes = container.slice(2 + metaLen);
    return { isFile: true, name: meta.name, mime: meta.mime, bytes };
  }
  return { isFile: false, text: str };
}

// Pixel limits. The pixel carrier is one base64 string (about 5.3 characters per pixel); browsers cap strings
// at 2^29 characters, so about 100 megapixels is the real ceiling. Above 30 megapixels the view warns first.
const IMAGE_HARD_PIXELS = 100e6;
const IMAGE_WARN_PIXELS = 30e6;
setPixelBudget(IMAGE_HARD_PIXELS);

const fmtSize = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);

function isPrintable(bytes) {
  if (!bytes.length) return false;
  let p = 0;
  for (const b of bytes) if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 0xc2) p++;
  return p / bytes.length > 0.85;
}

// Which techniques actually use the password (every other one ignores it, so the
// field is disabled for them instead of silently accepting a password that does nothing).
const PASSWORD_TECHNIQUES = new Set(['lsb_enhanced', 'spread_spectrum', 'stc_adaptive', 'jpeg_stc', ...Object.keys(ROBUST_TECHNIQUES)]);
// Keyed (coded) techniques: the password is the key of the embedding path; no password = a fixed public key.
const KEYED = new Set(['stc_adaptive', 'jpeg_stc', ...Object.keys(ROBUST_TECHNIQUES)]);
const DAMAGED_TEXT = EXPERIMENTAL_DAMAGED;
// One-line labels (algorithm names only in tooltips).
const TECH_LABEL = EXPERIMENTAL_LABELS;
const TECH_TIP = EXPERIMENTAL_TIPS;
const techLabel = (t) => TECH_LABEL[t] || t.replace(/_/g, ' ');
// Extras from the research work: one collapsed "Experimental" group at the end of the list, never the default.
const EXPERIMENTAL = ['stc_adaptive', 'jpeg_stc', 'robust_jpeg', 'robust_jpeg_q80'];
const EXPERIMENTAL_LABEL = EXPERIMENTAL_LABELS;
const HOW_IT_WORKS = {
  stc_adaptive: ['Changes pixel values by 1, mostly in textured areas; flat areas, pure black / white and transparent pixels are left alone.', 'A trellis code picks the set of changes that carries the data.', 'The password sets the order of the pixels used; extraction needs the same password (or none, if none was set).', 'Grey images stay grey; alpha is never changed. Output: lossless PNG.'],
  jpeg_stc: ['Changes quantised DCT coefficients of the JPEG by 1, mostly in busy 8x8 blocks; the image is not recompressed.', 'A trellis code picks the set of changes that carries the data.', 'The password sets the order of the coefficients used; extraction needs the same password.', 'Output: baseline JPEG with the same quantisation tables and metadata; data after the end of the original file is not kept.'],
  robust: ['Moves the average brightness of 8x8 blocks onto a keyed grid; JPEG re-encoding moves it less than the grid spacing.', 'Strong error correction and repetition over many blocks; tiny capacity.', 'The image must keep its size (or be scaled back to it) and must not be cropped.', 'Output: PNG; re-encoding by a platform within the tested range keeps the data.'],
};
const isJpegBytes = (b) => !!b && b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff;
const usesPassword = (kind, technique) => kind === 'file' || (kind === 'image' && PASSWORD_TECHNIQUES.has(technique));

/** Payload produced by password_encrypt (base64 of salt 16 + nonce 12 + AES-GCM ciphertext and tag 16). */
function looksPasswordEncrypted(text) {
  const t = (text || '').trim();
  if (t.length < 60 || !/^[A-Za-z0-9+/]+={0,2}$/.test(t)) return false;
  try { const b = base64ToBytes(t); return b.length >= 44 && !isPrintable(b.subarray(28)); } catch (e) { return false; }
}

/** Plain-language reason for a failed password decryption (WebCrypto gives an empty message). */
function decryptFailureText(e) {
  const reason = (e && e.message ? e.message : '').replace(/^.*decryption failed:\s*/is, '').replace(/^Failed to apply[^:]*:\s*/i, '').trim();
  return `Wrong password, or the hidden payload was changed after embedding (AES-GCM authentication failed)${reason && !/^OperationError$/i.test(reason) ? ` - ${reason}` : ''}.`;
}

const MediaSteganography = ({ onOpenInFiles, incoming }) => {
  const [carrierKind, setCarrierKind] = useState('image'); // image | audio | file
  const carrierKindNow = useRef('image');
  carrierKindNow.current = carrierKind;
  const [operation, setOperation] = useState('analyze'); // analyze | extract | embed
  const [technique, setTechnique] = useState('lsb');
  const [message, setMessage] = useState('');
  const [secretMode, setSecretMode] = useState('text'); // 'text' | 'file'
  const [secretMeta, setSecretMeta] = useState(null);    // {name, size}
  const [password, setPassword] = useState('');
  const [extracted, setExtracted] = useState('');
  const [extractIsFile, setExtractIsFile] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [copied, setCopied] = useState(false);

  // Loaded carrier state
  const [fileMeta, setFileMeta] = useState(null); // {name, size, type}
  const [thumb, setThumb] = useState(null);
  const [capacity, setCapacity] = useState('');
  const [carrierVersion, setCarrierVersion] = useState(0); // bumps on every load (resets the Analyze workspace)
  const [verifiedCapAll, setVerifiedCap] = useState({}); // `${carrierVersion}:${technique}` -> { advertised, verified }
  const verifiedCap = new Proxy({}, { get: (t, k) => verifiedCapAll[`${carrierVersion}:${String(k)}`] });
  const [verified, setVerified] = useState(null);
  const [capProgress, setCapProgress] = useState(0);
  const [capPartial, setCapPartial] = useState(null);
  const [capCancelled, setCapCancelled] = useState(false);
  const [showExperimental, setShowExperimental] = useState(false);
  const [overRec, setOverRec] = useState(null); // payload above the recommended fill, waiting for Continue
  const confirmOverRef = useRef(false);
  const [largePending, setLargePending] = useState(null); // { file, w, h, mb, sec } - large image waiting for Continue
  const capJobRef = useRef(null);
  // Real capacity: the largest payload that embeds and reads back byte-exact on this image (worker, by trial).
  useEffect(() => {
    if (carrierKind !== 'image' || !carrierRef.current || verifiedCapAll[`${carrierVersion}:${technique}`] || isExperimental(technique)) return undefined;
    let alive = true;
    const car = carrierRef.current;
    setCapProgress(0); setCapPartial(null); setCapCancelled(false);
    const onP = (f, partial) => { if (alive) { setCapProgress(f); if (partial) setCapPartial(partial); } };
    const job = workerCall(['stegformats/capacity.js'], ['verifiedCapacity'], [car, technique, ''], onP);
    capJobRef.current = job;
    let refine = null;
    const key = `${carrierVersion}:${technique}`;
    job.then((r) => {
      if (!(alive && carrierRef.current === car)) return;
      setVerifiedCap((v) => ({ ...v, [key]: r }));
      // A time-limited first figure is refined in the background (3 minutes); the last known figure stays shown.
      if (r && r.partial) {
        refine = workerCall(['stegformats/capacity.js'], ['verifiedCapacity'], [car, technique, '', 180000]);
        refine.then((r2) => { if (alive && carrierRef.current === car && r2 && r2.verified >= (r.verified || 0)) setVerifiedCap((v) => ({ ...v, [key]: { ...r2, recommended: r2.recommended != null ? r2.recommended : r.recommended, quality: r2.quality || r.quality } })); }).catch(() => {});
      }
    }).catch(() => {});
    return () => { alive = false; if (job.cancel) job.cancel(); if (refine && refine.cancel) refine.cancel(); };
  }, [carrierVersion, technique, carrierKind]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { if (technique === 'jpeg_stc' && !isJpegBytes(fileBytesRef.current)) setTechnique('lsb'); }, [carrierVersion]); // eslint-disable-line react-hooks/exhaustive-deps
  // Experimental techniques: a rough duration for this carrier (the code loads in the worker only now).
  const [expEstimate, setExpEstimate] = useState(null);
  const expJobRef = useRef(null);
  const [expProgress, setExpProgress] = useState(null);
  useEffect(() => {
    setExpEstimate(null);
    if (carrierKind !== 'image' || !carrierRef.current || !isExperimental(technique)) return undefined;
    if (technique === 'jpeg_stc' && !isJpegBytes(fileBytesRef.current)) return undefined;
    let alive = true;
    const job = workerCall(['steganography/experimental.js'], ['estimateExperimental'], [technique === 'jpeg_stc' ? fileBytesRef.current : carrierRef.current, technique]);
    job.then((r) => { if (alive) setExpEstimate(r); }).catch(() => {});
    return () => { alive = false; if (job.cancel) job.cancel(); };
  }, [carrierVersion, technique, carrierKind]); // eslint-disable-line react-hooks/exhaustive-deps
  const carrierRef = useRef(null);         // SIMG1/SWAV1 string, or Uint8Array for file
  const originalCarrierRef = useRef(null);  // kept for spread_spectrum extraction
  const fileBytesRef = useRef(null);        // raw bytes for the file path
  const secretBytesRef = useRef(null);      // raw bytes of an uploaded secret file
  const resultRef = useRef(null);           // embed result { blob, filename }
  const extractResultRef = useRef(null);    // extract result { blob, filename }
  const [hasResult, setHasResult] = useState(false);
  const [hasExtractDownload, setHasExtractDownload] = useState(false);
  const [reencoded, setReencoded] = useState(false);
  const lastEmbedRef = useRef(null);        // embed output kept for "Analyze the Embed output"
  const [analysis, setAnalysis] = useState(null); // Analyze-mode load: { kind, format, mime, name, size, bytes, carrier?, wavBytes?, lossy, decodeError?, text? }
  const [dragOver, setDragOver] = useState(false);
  const [loadingName, setLoadingName] = useState('');
  const analyzeInputRef = useRef(null);
  const fileInputRef = useRef(null);
  const secretInputRef = useRef(null);

  const reset = () => {
    setError(''); setInfo(''); setExtracted(''); setHasResult(false);
    setHasExtractDownload(false); setExtractIsFile(false);
    resultRef.current = null; extractResultRef.current = null;
  };

  // Payload size (bytes) of what WILL be embedded, for the capacity check.
  const payloadByteSize = () => {
    try {
      const s = buildPayloadString(message, secretMode === 'file' && secretBytesRef.current
        ? { name: secretMeta?.name || 'secret.bin', mime: '', bytes: secretBytesRef.current }
        : null);
      return enc.encode(s).length;
    } catch (e) { return 0; }
  };

  // Max payload parsed from the image capacity report, or null.
  const capacityMax = () => {
    const vc = verifiedCap[technique];
    if (vc) return vc.verified;
    const m = /Max payload:\s*(\d+)\s*bytes/.exec(capacity || '');
    return m ? Math.max(0, parseInt(m[1], 10) - FRAME_OVERHEAD) : null;
  };

  // The loaded file is shared by all modes; the kind buttons only change how it is used.
  const kindChosen = useRef(false); // true once the user picked a carrier type explicitly
  const onKindChange = (k) => {
    kindChosen.current = true;
    setCarrierKind(k);
    reset();
    setPassword('');
    if (k !== 'image' && technique !== 'lsb') setTechnique('lsb');
    const b = fileBytesRef.current;
    // A type that does not match the loaded file is not attempted: the action is disabled with the reason.
    const det = b ? detectContentKind(b).kind : null;
    if (b && fileMeta && k !== 'file' && (det === 'image' || det === 'audio') && det !== k) { carrierRef.current = null; setThumb(null); setCapacity(''); return; }
    if (b && fileMeta) handleUploadRef.current(new File([b], fileMeta.name, { type: fileMeta.type }), k);
    else { setThumb(null); setCapacity(''); carrierRef.current = null; originalCarrierRef.current = null; }
  };
  const handleUploadRef = useRef(null);

  const accept = carrierKind === 'image' ? 'image/*' : carrierKind === 'audio' ? 'audio/*' : '*/*';

  const loadToken = useRef(0);
  const handleUpload = useCallback(async (file, kindArg) => {
    if (!file) return;
    let carrierKind = kindArg || carrierKindNow.current;
    const token = ++loadToken.current;
    const stale = () => token !== loadToken.current;
    reset();
    setPassword('');
    setLoading(true);
    setFileMeta({ name: file.name, size: file.size, type: file.type || 'unknown' });
    setReencoded(false);
    carrierRef.current = null; setThumb(null); setCapacity('');
    try {
      // The bytes are the shared current file; the kind only decides how they are prepared.
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (stale()) return;
      fileBytesRef.current = bytes;
      // A newly chosen file decides its own kind (an explicit type button press keeps the chosen kind).
      if (!kindArg && !kindChosen.current) {
        const det = detectContentKind(bytes);
        const k = det.kind === 'image' || det.kind === 'audio' ? det.kind : 'file';
        if (k !== carrierKind) { carrierKind = k; setCarrierKind(k); if (k !== 'image') setTechnique('lsb'); }
      }
      if (carrierKind === 'image') {
        const { carrier, width, height, thumb: t } = await imageFileToCarrier(file);
        if (stale()) return;
        carrierRef.current = carrier;
        setThumb(t);
        try { setCapacity(stegAnalyzeCapacity(carrier, technique)); } catch (e) { setCapacity(''); }
        setInfo(`Image loaded: ${width} x ${height}px`);
      } else if (carrierKind === 'audio') {
        const { carrier, reencoded, fromAiff } = await audioFileToCarrier(file);
        if (stale()) return;
        carrierRef.current = carrier;
        setReencoded(reencoded);
        setInfo(reencoded ? 'Audio decoded and re-encoded to 16-bit WAV for embedding.' : fromAiff ? 'AIFF loaded (samples kept exactly; the stego file is saved as WAV).' : 'WAV loaded.');
      } else {
        setInfo(`File loaded: ${plural(bytes.length, 'byte')} (appended-data works on any type).`);
      }
      setCarrierVersion((v) => v + 1);
    } catch (e) {
      if (stale()) return;
      carrierRef.current = null; // the disabled action shows the reason
    } finally {
      if (!stale()) setLoading(false);
    }
  }, [technique]); // eslint-disable-line react-hooks/exhaustive-deps
  handleUploadRef.current = handleUpload;

  // Analyze mode: detect the type from the bytes and prepare everything the
  // workspace needs. Also primes the Embed / Extract carrier so switching mode
  // keeps the loaded file.
  const analyzeFile = useCallback(async (file, force = false) => {
    if (!file) return;
    setLargePending(null);
    loadToken.current++;
    reset();
    setLoading(true);
    setLoadingName(`${file.name || 'file'} (${(file.size / 1048576).toFixed(1)} MB)`);
    // Let "Loading..." paint before reading a large file.
    await new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const det = detectContentKind(bytes);
      const a = { ...det, name: file.name || 'pasted', size: bytes.length, bytes, lossy: false, file };
      registerFile(bytes, file);
      fileBytesRef.current = bytes;
      carrierRef.current = null; originalCarrierRef.current = null;
      setThumb(null); setCapacity('');
      let kindForEmbed = 'file';
      const dims = det.kind === 'image' ? imageDims(bytes) : null;
      const px = dims ? dims.width * dims.height : 0;
      if (px > IMAGE_HARD_PIXELS) {
        a.decodeError = `the image is ${dims.width} x ${dims.height} (${(px / 1e6).toFixed(0)} megapixels); the browser cannot hold it: the pixel carrier would exceed the largest string a browser allows (about ${IMAGE_HARD_PIXELS / 1e6} megapixels), so pixel tools cannot run. Structure and byte tools still work`;
      } else if (px > IMAGE_WARN_PIXELS && !force) {
        // large image: say what it costs and let the analyst continue
        setLargePending({ file, w: dims.width, h: dims.height, mb: Math.round((px * 24) / 1048576), sec: Math.max(1, Math.round((px / 1e6) * 0.4)) });
        setLoading(false); setLoadingName('');
        return;
      } else if (det.kind === 'image') {
        try {
          const { carrier, thumb: t } = await imageFileToCarrier(new Blob([bytes], { type: det.mime }));
          a.carrier = carrier; carrierRef.current = carrier; setThumb(t); kindForEmbed = 'image';
          try { setCapacity(stegAnalyzeCapacity(carrier, technique)); } catch (e) { /* ignore */ }
        } catch (e) {
          // Browsers refuse damaged images (bad IHDR CRC, truncated data); the lenient
          // pixel decoder often still reads them, which is exactly the CTF case.
          const lenient = bytes.length <= 64 * 1048576 ? await lenientImageCarrier(bytes) : null;
          if (lenient) { a.carrier = lenient.carrier; carrierRef.current = lenient.carrier; kindForEmbed = 'image'; a.lenientNote = /TIFF|BMP/.test(det.format) ? `This browser cannot display ${det.format}; it was read with the built-in decoder.` : `The browser refused this image (${e.message.replace(/\.$/, '')}); it was read with the lenient decoder.`; }
          else a.decodeError = `this browser cannot decode the image (${e.message})`;
        }
      } else if (det.kind === 'audio') {
        try {
          const large = bytes.length > 64 * 1048576 && (isWav(bytes) || /^AIFF/.test(det.format));
          if (large) {
            // Large WAV / AIFF: the worker cuts the first 16 MB of samples into a small WAV; the main
            // thread never decodes or copies the whole file. Byte-level tools still see every byte.
            // Only the header area and the first 16 MB of samples go to the worker (no whole-file copy).
            const h = await workerCall(['stegformats/wav.js'], ['audioHead'], [bytes.slice(0, 18 * 1048576), 16 * 1048576]);
            a.wavBytes = h.wav;
            const secs = (n) => (n == null ? '' : `${Math.round(n / h.sampleRate)} s`);
            const mmss = (sec) => `${Math.floor(sec / 60)}:${String(Math.floor(sec % 60)).padStart(2, '0')}`;
            a.coverage = { keptSec: h.keptFrames / h.sampleRate, totalSec: h.totalFrames ? h.totalFrames / h.sampleRate : null, label: `first ${mmss(h.keptFrames / h.sampleRate)}${h.totalFrames ? ` of ${mmss(h.totalFrames / h.sampleRate)}` : ''}` };
            a.headNote = `Large file (${(bytes.length / 1048576).toFixed(0)} MB): audio tools use the first ${secs(h.keptFrames)}${h.totalFrames ? ` of ${secs(h.totalFrames)}` : ''}. Structure and hidden-data tools cover the whole file.`;
            // Open another 16 MB window (e.g. at a time the whole-file scan reported) in the audio tools.
            a.openAt = (sec) => {
              const start = Math.max(0, Math.floor((Math.max(0, sec - 2)) * h.sampleRate));
              const w = audioHead(bytes, 16 * 1048576, start);
              const from = start / w.sampleRate, to = from + w.keptFrames / w.sampleRate;
              const label = `window ${mmss(from)} - ${mmss(to)}${w.totalFrames ? ` of ${mmss(w.totalFrames / w.sampleRate)}` : ''}`;
              setAnalysis((cur) => (cur && cur.openAt === a.openAt ? { ...cur, wavBytes: w.wav, coverage: { ...cur.coverage, startSec: from, keptSec: to - from, label }, headNote: `Large file (${(bytes.length / 1048576).toFixed(0)} MB): audio tools show the ${label}. Structure and hidden-data tools cover the whole file.`, windowN: (cur.windowN || 0) + 1 } : cur));
            };
            a.lossy = false;
          } else {
            // WAV / AIFF are read directly (bit-exact); everything else goes through the browser decoder.
            a.wavBytes = isWav(bytes) ? bytes : /^AIFF/.test(det.format) ? (() => { try { return aiffToWav(bytes); } catch (e) { return null; } })() : null;
            if (!a.wavBytes) a.wavBytes = await decodeToWav(bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.length));
            a.lossy = !/^(WAV|AIFF|AIFF-C|FLAC|Ogg FLAC)$/.test(det.format);
            carrierRef.current = encodeAudioCarrier(a.wavBytes); kindForEmbed = 'audio';
          }
          setReencoded(!isWav(bytes) && !/^AIFF/.test(det.format));
        } catch (e) { a.decodeError = e.message; }
      } else if (det.kind === 'text') {
        a.text = new TextDecoder('utf-8').decode(bytes);
      } else if (det.kind === 'file') {
        // Anything else: the File Analyzer's identification names the type.
        try {
          const { identifyFile } = await import('../lib/binary/fileIdentify.js');
          // Identification reads the header area; the first 16 MB is plenty and keeps large files responsive.
          const r = identifyFile(bytes.length > 16 * 1048576 ? bytes.subarray(0, 16 * 1048576) : bytes, file.name || '');
          a.ident = r;
          if (r && r.type && !/^unknown/i.test(r.type)) a.format = r.type;
        } catch (e) { /* keep the generic label */ }
      }
      setCarrierKind(kindForEmbed); kindChosen.current = false;
      setFileMeta({ name: a.name, size: bytes.length, type: det.mime });
      setAnalysis(a);
      setCarrierVersion((v) => v + 1);
    } catch (e) {
      setError(`Could not open file: ${e.message}`);
    } finally {
      setLoading(false);
    }
  }, [technique]);

  // Paste and drop listen on the window only while this view is visible (views stay mounted when hidden).
  useActiveKeydown((e) => {
    if (e.target && /INPUT|TEXTAREA/.test(e.target.tagName)) return;
    const f = e.clipboardData?.files?.[0];
    if (f) { e.preventDefault(); analyzeFile(f); return; }
    const t = e.clipboardData?.getData('text');
    if (t) { e.preventDefault(); analyzeFile(new File([t], 'pasted.txt', { type: 'text/plain' })); }
  }, { type: 'paste', enabled: operation === 'analyze' });

  // Drop anywhere in the view loads the file (and never lets the browser navigate away).
  const [winDrag, setWinDrag] = useState(false);
  const dragDepth = useRef(0);
  const hasFiles = (e) => e.dataTransfer && [...(e.dataTransfer.types || [])].includes('Files');
  useActiveKeydown((e) => { if (!hasFiles(e)) return; dragDepth.current++; setWinDrag(true); }, { type: 'dragenter' });
  useActiveKeydown(() => { dragDepth.current = Math.max(0, dragDepth.current - 1); if (!dragDepth.current) setWinDrag(false); }, { type: 'dragleave' });
  useActiveKeydown((e) => { if (hasFiles(e)) { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; } }, { type: 'dragover' });
  useActiveKeydown((e) => {
    dragDepth.current = 0; setWinDrag(false);
    if (!e.dataTransfer || !e.dataTransfer.files || !e.dataTransfer.files.length) return;
    e.preventDefault();
    const f = e.dataTransfer.files[0];
    if (opRef.current === 'analyze') analyzeRef.current(f); else handleUploadRef.current(f);
  }, { type: 'drop' });
  // "Send to Steganography": open the file exactly like the file input (Analyze mode), once per message.
  useEffect(() => {
    if (!incoming || !incoming.file) return;
    setOperation('analyze');
    analyzeRef.current ? analyzeRef.current(incoming.file) : analyzeFile(incoming.file);
  }, [incoming && incoming.at]); // eslint-disable-line react-hooks/exhaustive-deps
  const opRef = useRef('analyze');
  opRef.current = operation;
  const analyzeRef = useRef(null);
  analyzeRef.current = analyzeFile;

  const onDropFile = (e) => {
    e.preventDefault(); setDragOver(false);
    const f = e.dataTransfer?.files?.[0];
    if (f) { e.stopPropagation(); setWinDrag(false); analyzeFile(f); return; }
    const t = e.dataTransfer?.getData('text');
    if (t) analyzeFile(new File([t], 'dropped.txt', { type: 'text/plain' }));
  };

  const switchOperation = (op) => {
    if (resultRef.current) lastEmbedRef.current = resultRef.current;
    setOperation(op);
    reset();
    setTryAll(null); setExtractFail(null);
    // One current file for all modes: a file loaded in Extract / Embed is analysed when switching back.
    const b = fileBytesRef.current;
    if (op === 'analyze' && b && fileMeta && (!analysis || analysis.bytes !== b)) analyzeFile(new File([b], fileMeta.name, { type: fileMeta.type }));
  };

  // Load the most recent Embed output as the carrier to analyse.
  const analyzeEmbedOutput = () => {
    const r = lastEmbedRef.current;
    if (!r) return;
    analyzeFile(new File([r.blob], r.filename, { type: r.blob.type }));
  };

  const onTechniqueChange = (t) => {
    setTechnique(t);
    if (t !== technique) setPassword('');
    if (carrierKind === 'image' && carrierRef.current) {
      try { setCapacity(stegAnalyzeCapacity(carrierRef.current, t)); } catch (e) { setCapacity(''); }
    }
  };

  // Optional AES-GCM + password protection of the payload (reuses app ops).
  const encryptPayload = async (text) => {
    if (!password) return text;
    return await applyOperation('password_encrypt', text, { password });
  };
  const decryptPayload = async (text) => {
    if (!password) {
      if (looksPasswordEncrypted(text)) throw Object.assign(new Error('This payload is password-encrypted (AES-GCM). Enter the password and extract again.'), { needsPassword: true });
      return text;
    }
    try { return await decryptString(text.trim(), password); } catch (e) { throw new Error(decryptFailureText(e)); }
  };
  const pw = usesPassword(carrierKind, technique) ? password : '';

  // Capacity of every image technique for the loaded carrier: [{ technique, max }].
  const allCapacities = () => {
    if (carrierKind !== 'image' || !carrierRef.current) return [];
    return IMAGE_TECHNIQUES.map((t) => {
      try { const m = /Max payload:\s*(\d+)\s*bytes/.exec(stegAnalyzeCapacity(carrierRef.current, t) || ''); return m ? { technique: t, max: parseInt(m[1], 10) } : null; } catch (e) { return null; }
    }).filter(Boolean);
  };

  // Extract with every image technique (spread spectrum only with an original loaded).
  const [tryAll, setTryAll] = useState(null); // { results: [{ technique, ok, note }] }
  const extractAllTechniques = () => {
    if (carrierKind !== 'image' || !carrierRef.current) return;
    reset();
    const results = [];
    let found = null;
    for (const t of IMAGE_TECHNIQUES) {
      if (t === 'spread_spectrum' && !originalCarrierRef.current) { results.push({ technique: t, ok: false, note: 'needs the original cover image' }); continue; }
      try {
        const raw = stegExtractImage(carrierRef.current, t, PASSWORD_TECHNIQUES.has(t) ? password : '', t === 'spread_spectrum' ? originalCarrierRef.current : undefined);
        const uf = unframePayload(raw);
        if (uf.framed && !uf.ok) throw new Error('integrity check failed');
        const out = uf.payload;
        const parsed = parseExtracted(out);
        const ok = parsed.isFile || (out && isTextLike(out));
        results.push({ technique: t, ok, note: ok ? (parsed.isFile ? `file ${parsed.name || ''} (${parsed.bytes.length} bytes)` : `${out.length} characters`) : 'noise only' });
        if (ok && !found) found = { t, out };
      } catch (e) { results.push({ technique: t, ok: false, note: 'nothing recoverable' }); }
    }
    setTryAll({ results });
    if (found) { onTechniqueChange(found.t); presentExtracted(found.out); setInfo(`Recovered with ${found.t.replace(/_/g, ' ')}.`); }
    else setError('No technique of this tool recovers anything from this image. Run everything in Analyze checks for data hidden by other tools.');
  };
  const analyzeLoadedFile = () => {
    const b = fileBytesRef.current;
    if (!b) return;
    setOperation('analyze');
    analyzeFile(new File([b], fileMeta?.name || 'file.bin'));
  };

  const getSecret = () => (secretMode === 'file' && secretBytesRef.current)
    ? { name: secretMeta?.name || 'secret.bin', mime: '', bytes: secretBytesRef.current }
    : null;

  // Turn an extracted string into UI text + a downloadable blob (always).
  const presentExtracted = (str) => {
    const parsed = parseExtracted(str);
    if (parsed.isFile) {
      extractResultRef.current = { blob: new Blob([parsed.bytes], { type: parsed.mime || 'application/octet-stream' }), filename: parsed.name || 'secret.bin' };
      setExtractIsFile(true);
      setExtracted(isPrintable(parsed.bytes)
        ? dec.decode(parsed.bytes)
        : `[binary file recovered: ${parsed.name || 'secret.bin'} - ${parsed.bytes.length.toLocaleString()} bytes]\nUse "Save" to keep the exact bytes.`);
    } else {
      extractResultRef.current = { blob: new Blob([enc.encode(parsed.text)], { type: 'text/plain;charset=utf-8' }), filename: 'secret.txt' };
      setExtractIsFile(false);
      setExtracted(parsed.text);
    }
    setHasExtractDownload(true);
  };

  const doEmbed = useCallback(async () => {
    reset();
    const secret = getSecret();
    if (!secret && !message.trim()) { setError('Enter a message, or switch the secret to File and upload one.'); return; }
    setLoading(true);
    try {
      const payloadString = buildPayloadString(message, secret);
      // Honest capacity check for image carriers.
      if (carrierKind === 'image') {
        if (verifiedCap[technique] && verifiedCap[technique].limit) throw new Error(`${verifiedCap[technique].limit[0].toUpperCase()}${verifiedCap[technique].limit.slice(1)}. Use lsb, pvd, dct or dwt for this image.`);
        const max = capacityMax();
        const size = enc.encode(payloadString).length;
        if (max != null && size > max) {
          const fits = allCapacities().filter((c) => c.max >= size && c.technique !== technique).sort((a, b) => b.max - a.max);
          const best = allCapacities().sort((a, b) => b.max - a.max)[0];
          const hint = fits.length
            ? `Techniques that fit: ${fits.map((c) => `${c.technique.replace(/_/g, ' ')} (up to ${c.max.toLocaleString()} bytes)`).join(', ')}.`
            : `No technique fits on this image - the largest is ${best ? `${best.technique.replace(/_/g, ' ')} at ${best.max.toLocaleString()} bytes` : 'unknown'}. Use an image about ${best && best.max ? Math.ceil(size / best.max) : 2}x larger in pixels, or shorten the secret by ${(size - (best ? best.max : max)).toLocaleString()} bytes.`;
          throw new Error(`Payload is ${size.toLocaleString()} bytes but ${technique.replace(/_/g, ' ')} on this image holds at most ${max.toLocaleString()} bytes. ${hint}`);
        }
        // Above the recommended fill: a warning with Continue (never a refusal).
        const vc = verifiedCap[technique];
        if (vc && vc.recommended != null && size > vc.recommended && !confirmOverRef.current) {
          setOverRec({ size, rec: vc.recommended, ssim: vc.quality && vc.quality.ssim, png: vc.pngSize });
          setLoading(false);
          return;
        }
      }
      confirmOverRef.current = false; setOverRec(null);
      const secretNote = secret ? `file "${secret.name}" (${secret.bytes.length.toLocaleString()} bytes)` : 'text message';
      if (carrierKind === 'image' && isExperimental(technique)) {
        if (technique === 'jpeg_stc' && !isJpegBytes(fileBytesRef.current)) throw new Error('Adaptive coded JPEG needs a JPEG file as the carrier.');
        if (!carrierRef.current) throw new Error('Open an image first');
        const framed = framePayload(payloadString);
        // embed, write, decode the written file and read the secret back: all in the worker (cancellable)
        setExpProgress(0);
        const call = workerCall(['steganography/experimental.js'], ['embedExperimentalJob'], [technique === 'jpeg_stc' ? fileBytesRef.current : carrierRef.current, framed, technique, pw], (f) => setExpProgress(f));
        expJobRef.current = call;
        let job;
        try { job = await call; } finally { expJobRef.current = null; setExpProgress(null); }
        if (!job.ok) { setVerified(false); throw new Error('Not embedded: the read-back from the written file differs from the secret. Use a shorter secret.'); }
        setVerified(true);
        const blob = new Blob([job.out], { type: job.mime });
        const base = (fileMeta?.name || 'image').replace(/\.[^.]+$/, '');
        resultRef.current = { blob, filename: `${base}_stego.${job.ext}` };
        lastEmbedRef.current = resultRef.current;
        setThumb(URL.createObjectURL(blob));
        setHasResult(true);
        const before = job.sizeBefore || (fileMeta ? fileMeta.size : 0);
        setInfo(`Embedded ${secretNote} with ${techLabel(technique)} - verified by reading it back. ${job.changes.toLocaleString()} ${technique === 'jpeg_stc' ? 'coefficients' : 'values'} changed${job.quality ? `; SSIM ${job.quality.ssim.toFixed(4)}, PSNR ${Number.isFinite(job.quality.psnr) ? job.quality.psnr.toFixed(1) : 'inf'} dB` : ''}; output ${fmtSize(job.sizeAfter)} (input ${fmtSize(before)})${job.progressive ? ', written as baseline' : ''}.`);
      } else if (carrierKind === 'image') {
        if (!carrierRef.current) throw new Error('Open an image first');
        // Length + CRC-32 framing, then a read-back from the produced PNG before the download is offered.
        const framed = framePayload(payloadString);
        // Embed, PNG writing, read-back and the quality measure run in a worker (the page stays responsive).
        const job = await workerCall(['stegformats/capacity.js'], ['embedImageJob'], [carrierRef.current, framed, technique, pw]);
        // Spread spectrum is non-blind: keep the ORIGINAL carrier for extraction.
        if (technique === 'spread_spectrum') originalCarrierRef.current = carrierRef.current;
        const blob = new Blob([job.png], { type: 'image/png' });
        const back = job.ok ? framed : job.back;
        if (back !== framed) {
          setVerified(false);
          throw new Error(`Not embedded: ${technique.replace(/_/g, ' ')} could not carry this secret intact on this image (the read-back differs${back ? ` from byte ${firstDiff(back, framed)}` : ''}). ${verifiedCap[technique] ? `Verified capacity for this image is about ${verifiedCap[technique].verified.toLocaleString()} bytes; ` : ''}use a shorter secret or lsb / pvd.`);
        }
        setVerified(true);
        const base = (fileMeta?.name || 'image').replace(/\.[^.]+$/, '');
        resultRef.current = { blob, filename: `${base}_stego.png` };
        lastEmbedRef.current = resultRef.current;
        setThumb(URL.createObjectURL(blob));
        setHasResult(true);
        setInfo(`Embedded ${secretNote} with ${techLabel(technique)} - verified by reading it back. Image change: SSIM ${job.quality.ssim.toFixed(KEYED.has(technique) ? 4 : 3)}, PSNR ${Number.isFinite(job.quality.psnr) ? job.quality.psnr.toFixed(1) : 'inf'} dB${job.quality.maxDelta != null ? `, largest change ${job.quality.maxDelta} levels in a channel (${(job.quality.changedPixels || 0).toLocaleString()} pixels changed)` : ''}${job.quality.ssim < 0.95 ? ' - visible changes are likely; a shorter secret changes less' : ''}. Output ${fmtSize(job.png.length)} (input ${fmtSize(fileMeta ? fileMeta.size : 0)}). Save the stego PNG below.${technique === 'spread_spectrum' ? ' Keep the ORIGINAL image to extract later.' : ''}${KEYED.has(technique) ? (pw ? ' Keyed with the password.' : ' No password: public key - anyone with this tool can read it.') : ''}`);
      } else if (carrierKind === 'audio') {
        if (!carrierRef.current) throw new Error('Open an audio file first');
        const framed = framePayload(payloadString);
        const modified = stegEmbedAudio(carrierRef.current, framed);
        let back = null; try { back = stegExtractAudio(modified); } catch (e) { back = null; }
        if (back !== framed) { setVerified(false); throw new Error('Not embedded: the audio read-back differs from the secret (it may be too long for this file).'); }
        setVerified(true);
        const wavBuf = decodeAudioCarrier(modified);
        const blob = new Blob([wavBuf], { type: 'audio/wav' });
        const base = (fileMeta?.name || 'audio').replace(/\.[^.]+$/, '');
        resultRef.current = { blob, filename: `${base}_stego.wav` };
        lastEmbedRef.current = resultRef.current;
        setHasResult(true);
        setInfo(`Embedded ${secretNote} in audio (LSB) - verified by reading it back. Save the stego WAV below.`);
      } else {
        if (!fileBytesRef.current) throw new Error('Open a file first');
        const payloadText = await encryptPayload(payloadString);
        const out = appendEmbedBytes(fileBytesRef.current, enc.encode(payloadText));
        const type = fileMeta?.type && fileMeta.type !== 'unknown' ? fileMeta.type : 'application/octet-stream';
        const blob = new Blob([out], { type });
        const name = fileMeta?.name || 'carrier.bin';
        const dot = name.lastIndexOf('.');
        const filename = dot > 0 ? `${name.slice(0, dot)}_stego${name.slice(dot)}` : `${name}_stego`;
        resultRef.current = { blob, filename };
        lastEmbedRef.current = resultRef.current;
        setHasResult(true);
        setInfo(`Appended ${secretNote} after the file EOF${password ? ' (AES-GCM encrypted)' : ''}. The file still opens normally. Save it below.`);
      }
    } catch (e) {
      setError(`Embed failed: ${e.message}`);
    } finally {
      setLoading(false);
    }
  }, [carrierKind, message, technique, password, pw, fileMeta, secretMode, secretMeta, capacity, verifiedCapAll, carrierVersion]);

  const [extractFail, setExtractFail] = useState(null); // 'nothing' | 'password' | null
  const doExtract = useCallback(async () => {
    reset();
    setTryAll(null); setExtractFail(null);
    setLoading(true);
    try {
      if (carrierKind === 'image') {
        if (!carrierRef.current) throw new Error('Open the stego image first');
        const original = technique === 'spread_spectrum' ? originalCarrierRef.current : undefined;
        if (technique === 'spread_spectrum' && !original) {
          throw new Error('Spread spectrum is non-blind: load the ORIGINAL cover image via "Original (spread spectrum)" to extract.');
        }
        let out;
        try {
          if (isExperimental(technique)) {
            if (technique === 'jpeg_stc' && !isJpegBytes(fileBytesRef.current)) throw new Error('Adaptive coded JPEG reads from a JPEG file');
            out = await workerCall(['steganography/experimental.js'], ['extractExperimental'], [technique === 'jpeg_stc' ? fileBytesRef.current : carrierRef.current, technique, pw]);
          } else out = stegExtractImage(carrierRef.current, technique, pw, original);
        } catch (e) {
          if (KEYED.has(technique) && (e.message || '').includes(DAMAGED_TEXT)) { setExtractFail('nothing'); throw new Error(`${DAMAGED_TEXT}.`); }
          if (pw && /password|decrypt|auth|cipher|tag/i.test(e.message || '')) { setExtractFail('password'); throw new Error(decryptFailureText(e)); }
          setExtractFail('nothing');
          throw new Error(`Nothing recoverable with the ${technique.replace(/_/g, ' ')} technique.${PASSWORD_TECHNIQUES.has(technique) ? ` This technique is password-protected: ${pw ? 'the password may be wrong' : 'if a password was used when embedding, enter it'}.` : ''}`);
        }
        const uf = unframePayload(out);
        if (uf.framed && !uf.ok) { setExtractFail('nothing'); throw new Error(KEYED.has(technique) ? `${DAMAGED_TEXT} (the CRC-32 check failed).` : `Data damaged or wrong technique: the integrity check (CRC-32) of the ${technique.replace(/_/g, ' ')} payload failed.`); }
        out = uf.payload;
        const parsed = parseExtracted(out);
        if (!parsed.isFile && !(out && isTextLike(out))) {
          setExtractFail('nothing');
          throw new Error(`Nothing recoverable with the ${technique.replace(/_/g, ' ')} technique - the bits read back as noise.${PASSWORD_TECHNIQUES.has(technique) ? ` This technique is password-protected: ${pw ? 'the password may be wrong' : 'if a password was used when embedding, enter it'}.` : ''}`);
        }
        presentExtracted(out);
        setInfo(KEYED.has(technique) ? `Extracted with ${techLabel(technique)} (header and CRC-32 verified).` : 'Extracted payload from image.');
      } else if (carrierKind === 'audio') {
        if (!carrierRef.current) throw new Error('Open the stego audio first');
        let out;
        try { out = stegExtractAudio(carrierRef.current); } catch (e) { setExtractFail('nothing'); throw new Error('Nothing recoverable with the audio LSB technique of this tool.'); }
        { const uf = unframePayload(out); if (uf.framed && !uf.ok) { setExtractFail('nothing'); throw new Error('Data damaged or wrong technique: the integrity check (CRC-32) of the audio payload failed.'); } out = uf.payload; }
        presentExtracted(out);
        setInfo('Extracted payload from audio.');
      } else {
        if (!fileBytesRef.current) throw new Error('Open the stego file first');
        let raw;
        try { raw = appendExtractBytes(fileBytesRef.current); } catch (e) { setExtractFail('nothing'); throw new Error('Nothing recoverable: this file has no appended-data container from this tool.'); }
        const payloadText = dec.decode(raw);
        try { presentExtracted(await decryptPayload(payloadText)); } catch (e) { setExtractFail('password'); throw e; }
        setInfo('Extracted appended payload from file.');
      }
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }, [carrierKind, technique, password, pw]);

  const loadOriginal = useCallback(async (file) => {
    if (!file) return;
    try {
      const { carrier } = await imageFileToCarrier(file);
      originalCarrierRef.current = carrier;
      setInfo('Original cover image loaded for spread-spectrum extraction.');
    } catch (e) {
      setError(`Could not open the original: ${e.message}`);
    }
  }, []);

  const onSecretUpload = useCallback(async (file) => {
    if (!file) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      secretBytesRef.current = bytes;
      setSecretMeta({ name: file.name, size: bytes.length });
      setInfo(`Secret file ready: ${file.name} (${bytes.length.toLocaleString()} bytes).`);
    } catch (e) {
      setError(`Failed to read secret file: ${e.message}`);
    }
  }, []);

  const download = () => { if (resultRef.current) downloadBlob(resultRef.current.blob, resultRef.current.filename); };
  const downloadExtracted = () => { if (extractResultRef.current) downloadBlob(extractResultRef.current.blob, extractResultRef.current.filename); };

  const copyExtracted = async () => {
    try { await navigator.clipboard.writeText(extracted); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch (e) { /* no clipboard */ }
  };

  const KindButton = ({ value, icon: Icon, label }) => (
    <button className={`steg-kind-btn ${carrierKind === value ? 'active' : ''}`} onClick={() => onKindChange(value)}>
      <Icon size={15} /> {label}
    </button>
  );

  // Phone layout: open sheet, the workspace's second bar button, and the result scroll after a bar action.
  const [mSheet, setMSheet] = useState(null);
  const [mSecondary, setMSecondary] = useState(null);
  const mobileCtx = React.useMemo(() => ({ sheet: mSheet, setSheet: setMSheet, secondary: mSecondary, setSecondary: setMSecondary, replaceFile: () => analyzeInputRef.current?.click() }), [mSheet, mSecondary]);
  useEffect(() => { setMSheet(null); }, [carrierVersion, operation]);
  const mobileRunRef = useRef(false);
  const panelRef = useRef(null);
  useEffect(() => {
    if (!mobileRunRef.current || loading) return;
    mobileRunRef.current = false;
    const el = panelRef.current && panelRef.current.querySelector('.steg-error, .steg-info');
    if (el) el.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }, [loading, info, error]);
  const runMobileAction = () => { mobileRunRef.current = true; (operation === 'embed' ? doEmbed : doExtract)(); };

  return (
    <PasswordProvider>
    <StegMobileContext.Provider value={mobileCtx}>
    <div ref={panelRef} className={`steg-panel ${operation === 'analyze' ? 'steg-panel-wide' : ''}`}>
      {winDrag && <div className="steg-drop-overlay"><Upload size={28} /> Drop to {operation === 'analyze' ? 'analyze' : 'open'} the file</div>}
      <div className="steg-head">
        <h2>Steganography</h2>
      </div>

      <div className="steg-opswitch">
        <button className={operation === 'analyze' ? 'active' : ''} onClick={() => switchOperation('analyze')}><FileSearch size={15} /> Analyze</button>
        <button className={operation === 'extract' ? 'active' : ''} onClick={() => switchOperation('extract')}>Extract</button>
        <button className={operation === 'embed' ? 'active' : ''} onClick={() => switchOperation('embed')}>Embed</button>
      </div>

      {operation === 'analyze' && (
        <>
          <input ref={analyzeInputRef} type="file" style={{ display: 'none' }}
            onChange={(e) => { analyzeFile(e.target.files[0]); e.target.value = ''; }} />
          <div className={`steg-drop ${analysis ? 'compact' : ''} ${dragOver ? 'over' : ''}`}
            role="button" tabIndex={0}
            onClick={() => analyzeInputRef.current?.click()}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); analyzeInputRef.current?.click(); } }}
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={onDropFile}>
            <Upload size={analysis ? 16 : 28} />
            <div className="steg-drop-text">
              <strong>{analysis ? 'Drop another file' : 'Drop any file to analyse'}</strong>
              <span>{analysis ? 'or click / paste' : 'or click to browse, or paste (Ctrl+V) a file or text'}</span>
            </div>
            {analysis && (
              <span className="steg-drop-file">
                <span className="steg-tag">{analysis.format}</span> {analysis.name} - {analysis.size.toLocaleString('en-US')} bytes
              </span>
            )}
            {loading && <span className="steg-drop-file steg-loading"><span className="steg-spinner" /> Loading {loadingName}...</span>}
          </div>
          {!analysis && lastEmbedRef.current && (
            <button className="steg-upload steg-inline-btn" onClick={analyzeEmbedOutput} disabled={loading}>
              Analyze Embed output ({lastEmbedRef.current.filename})
            </button>
          )}
          {largePending && (
            <div className="steg-hint steg-large">
              Large image: {largePending.w.toLocaleString()} x {largePending.h.toLocaleString()} ({(largePending.w * largePending.h / 1e6).toFixed(0)} megapixels). Analysis may take about {largePending.sec} s and {largePending.mb.toLocaleString()} MB of memory (limit about {IMAGE_HARD_PIXELS / 1e6} megapixels).
              {' '}<button type="button" className="steg-upload steg-inline-btn" onClick={() => analyzeFile(largePending.file, true)}>Continue</button>
              {' '}<button type="button" className="steg-upload steg-inline-btn" onClick={() => setLargePending(null)}>Cancel</button>
            </div>
          )}
          {error && <div className="steg-error"><AlertTriangle size={14} /> {error}</div>}
          {analysis && !loading && <StegoAnalysis analysis={analysis} version={carrierVersion} onOpenInFiles={onOpenInFiles} />}
          {(!analysis || loading) && (
            <div className="mobile-bar steg-mbar">
              <button type="button" className="mobile-bar-btn primary" onClick={() => analyzeInputRef.current?.click()} disabled={loading}><Upload size={16} aria-hidden="true" /> Open file</button>
            </div>
          )}
        </>
      )}

      {operation !== 'analyze' && (<>
      <div className="steg-kinds">
        <KindButton value="image" icon={ImageIcon} label="Image" />
        <KindButton value="audio" icon={Music} label="Audio" />
        <KindButton value="file" icon={FileLock2} label="Any file / binary" />
      </div>
      <div className="steg-grid">
        <div className="steg-col">
          <label className="steg-label">Carrier</label>
          <input ref={fileInputRef} type="file" accept={accept} style={{ display: 'none' }}
            onChange={(e) => { handleUpload(e.target.files[0]); e.target.value = ''; }} />
          <button className="steg-upload" onClick={() => fileInputRef.current?.click()} disabled={loading}>
            <Upload size={16} /> {fileMeta ? 'Replace' : 'Open file'}
          </button>
          {fileMeta && (
            <div className="steg-filemeta">{fileMeta.name} - {(fileMeta.size / 1024).toFixed(1)} KB</div>
          )}
          {thumb && (
            <div className="steg-preview-frame" title="Drag the bottom-right corner to resize">
              <img className="steg-thumb" src={thumb} alt="carrier preview" />
            </div>
          )}

          {carrierKind === 'image' && (
            <>
              <label className="steg-label">Technique</label>
              <select className="steg-select" value={technique} onChange={(e) => onTechniqueChange(e.target.value)}>
                {IMAGE_TECHNIQUES.filter((t) => !EXPERIMENTAL.includes(t)).map((t) => <option key={t} value={t} title={TECH_TIP[t] || ''}>{techLabel(t)}</option>)}
                {(showExperimental || EXPERIMENTAL.includes(technique)) && (
                  <optgroup label="Experimental">
                    {EXPERIMENTAL.filter((t) => t !== 'jpeg_stc' || isJpegBytes(fileBytesRef.current)).map((t) => <option key={t} value={t} title={TECH_TIP[t] || ''}>{EXPERIMENTAL_LABEL[t] || techLabel(t)}</option>)}
                  </optgroup>
                )}
              </select>
              <label className="steg-check steg-experimental"><input type="checkbox" checked={showExperimental || EXPERIMENTAL.includes(technique)} onChange={(e) => { setShowExperimental(e.target.checked); if (!e.target.checked && EXPERIMENTAL.includes(technique)) onTechniqueChange('lsb'); }} /> Show experimental techniques</label>
              {HOW_IT_WORKS[ROBUST_TECHNIQUES[technique] ? 'robust' : technique] && (
                <details className="steg-howto">
                  <summary>How it works</summary>
                  <ul>{HOW_IT_WORKS[ROBUST_TECHNIQUES[technique] ? 'robust' : technique].map((l) => <li key={l}>{l}</li>)}</ul>
                </details>
              )}
              {operation === 'embed' && ROBUST_TECHNIQUES[technique] && (
                <div className="steg-hint steg-envelope">{ROBUST_ENVELOPE.measured ? <>Tested to survive: {(ROBUST_ENVELOPE.supported[ROBUST_TECHNIQUES[technique]] || []).join('; ') || 'nothing at the 99% bar'}.<br />Not supported: {ROBUST_ENVELOPE.notSupported.join('; ')}.</> : 'Survival range not measured.'}</div>
              )}
              {capacity && <pre className="steg-capacity">{capacity}</pre>}
              {operation === 'embed' && !isExperimental(technique) && (verifiedCap[technique]
                ? (() => { const v = verifiedCap[technique]; return <div className={`steg-hint ${v.verified === 0 ? 'steg-enc-on' : ''}`}>{v.limit ? `Spread spectrum cannot carry data on this image: ${v.limit.replace(/^spread spectrum /, '')} - choose another technique.` : v.verified === 0 ? `${technique.replace(/_/g, ' ')} cannot carry data intact on this image - choose another technique.` : <>Verified capacity for this image: {v.exact === false ? 'at least ' : ''}{v.verified.toLocaleString()} bytes{v.verified < v.advertised ? ` of the nominal ${v.advertised.toLocaleString()}` : ''}{v.partial ? ' (still calculating in the background; the figure may grow)' : ''}.{v.recommended != null && v.recommended < v.verified ? <><br />Recommended for invisible changes: up to {v.recommended.toLocaleString()} bytes{v.quality ? ` (SSIM ${v.quality.ssim.toFixed(3)}, PSNR ${v.quality.psnr.toFixed(1)} dB${v.pngSize ? `, output about ${fmtSize(v.pngSize)} vs ${fmtSize(fileMeta ? fileMeta.size : 0)} now` : ''})` : ''}.<br />{KEYED.has(technique) ? 'Above that, detection gets easier' : 'Above that, visible changes are likely and the file grows'}; Embed still allows up to the verified capacity.</> : v.quality ? ` Full use keeps SSIM ${v.quality.ssim.toFixed(3)}${v.pngSize ? `; output about ${fmtSize(v.pngSize)}` : ''}.` : ''}</>}</div>; })()
                : carrierRef.current ? <div className="steg-hint">{capCancelled ? 'Capacity check canceled - Embed still reads every secret back before saving.' : <>{capPartial ? `At least ${capPartial.verified.toLocaleString()} bytes so far - refining` : 'Checking the real capacity'}... {Math.round(capProgress * 100)}% <button type="button" className="steg-upload steg-inline-btn" onClick={() => { if (capJobRef.current && capJobRef.current.cancel) capJobRef.current.cancel(); setCapCancelled(true); }}>Cancel</button></>}</div> : null)}
              {operation === 'extract' && technique === 'spread_spectrum' && (
                <>
                  <label className="steg-label">Original (spread spectrum)</label>
                  <input type="file" accept="image/*" className="steg-fileinput"
                    onChange={(e) => { loadOriginal(e.target.files[0]); e.target.value = ''; }} />
                </>
              )}
            </>
          )}
        </div>

        <div className="steg-col">
          {operation === 'embed' ? (
            <>
              <label className="steg-label steg-label-plain">Secret</label>
              <div className="steg-opswitch steg-secret-switch">
                <button className={secretMode === 'text' ? 'active' : ''} onClick={() => { setSecretMode('text'); }}>Text</button>
                <button className={secretMode === 'file' ? 'active' : ''} onClick={() => { setSecretMode('file'); }}>File</button>
              </div>
              {secretMode === 'text' ? (
                <textarea className="steg-textarea" value={message} onChange={(e) => setMessage(e.target.value)}
                  placeholder="Enter the secret to hide..." spellCheck={false} />
              ) : (
                <>
                  <input ref={secretInputRef} type="file" accept="*/*" style={{ display: 'none' }}
                    onChange={(e) => { onSecretUpload(e.target.files[0]); e.target.value = ''; }} />
                  <button className="steg-upload" onClick={() => secretInputRef.current?.click()} disabled={loading}>
                    <Upload size={16} /> {secretMeta ? 'Replace' : 'Open secret file'}
                  </button>
                  {secretMeta && <div className="steg-filemeta">{secretMeta.name} - {(secretMeta.size / 1024).toFixed(1)} KB (hidden byte-for-byte)</div>}
                </>
              )}
              {(() => {
                const size = payloadByteSize();
                const max = carrierKind === 'image' ? capacityMax() : null;
                if (!size) return null;
                const over = max != null && size > max;
                return (
                  <div className={`steg-payload-size ${over ? 'over' : ''}`}>
                    Payload: {size.toLocaleString()} bytes{max != null ? ` / capacity ${max.toLocaleString()} bytes` : ''}
                    {over ? ' - too large for this carrier/technique' : ''}
                  </div>
                );
              })()}
            </>
          ) : (
            <>
              <label className="steg-label steg-label-plain steg-result">Recovered {extractIsFile ? 'file' : 'message'}</label>
              <div className="steg-extract-wrap steg-result">
                <textarea className="steg-textarea" value={extracted} readOnly placeholder="Recovered payload appears here..." spellCheck={false} />
                {extracted && !extractIsFile && (
                  <button className="steg-copy" onClick={copyExtracted}>{copied ? <Check size={13} /> : <Copy size={13} />} {copied ? 'Copied' : 'Copy'}</button>
                )}
              </div>
              {hasExtractDownload && (
                <button className="steg-download steg-result" onClick={downloadExtracted}>
                  <Download size={15} /> Save {extractResultRef.current?.filename}
                </button>
              )}
            </>
          )}

          <label className="steg-label">
            <Shield size={12} /> Password {carrierKind === 'file' ? '(AES-GCM encrypts the payload)' : usesPassword(carrierKind, technique) ? `(used by ${techLabel(technique)})` : ''}
          </label>
          {usesPassword(carrierKind, technique) ? (
            <input className="steg-input" type="text" spellCheck={false} value={password} onChange={(e) => setPassword(e.target.value)}
              placeholder="optional password" autoComplete="off" />
          ) : (
            <>
              <input className="steg-input" type="text" value="" disabled aria-describedby="steg-pw-note" placeholder="not used" />
              <div id="steg-pw-note" className="steg-hint">Not used by this technique.</div>
            </>
          )}

          {operation === 'embed' && carrierKind === 'audio' && carrierRef.current && (() => { const c = audioCapacity(carrierRef.current); return c != null ? <div className="steg-hint">Capacity of this audio: {c.toLocaleString()} bytes.</div> : null; })()}
          {usesPassword(carrierKind, technique) && KEYED.has(technique) && carrierKind === 'image' ? (
            <div className={`steg-hint ${password ? 'steg-enc-on' : ''}`}>{password ? 'Extraction needs the same password.' : 'No password: anyone with this tool can read it back.'}</div>
          ) : operation === 'embed' && usesPassword(carrierKind, technique) && (
            <div className={`steg-hint ${password ? 'steg-enc-on' : ''}`}>{password ? 'The secret will be encrypted with the password above.' : 'Not encrypted (no password).'}</div>
          )}
          {fileMeta && carrierKind !== 'file' && !carrierRef.current && !loading && (
            <div className="steg-hint steg-enc-on">{(() => { const d = fileBytesRef.current ? detectContentKind(fileBytesRef.current).kind : null; return d && d !== carrierKind && (d === 'image' || d === 'audio') ? `This file is ${d}; choose ${d === 'image' ? 'Image' : 'Audio'} or Any file.` : `Not usable as ${carrierKind === 'image' ? 'an image' : 'an audio'} carrier (not decodable or too large); choose Any file to append data.`; })()}</div>
          )}
          <button className="steg-action" onClick={operation === 'embed' ? doEmbed : doExtract} disabled={loading || (fileMeta && carrierKind !== 'file' && !carrierRef.current)}>
            {loading ? 'Working...' : operation === 'embed' ? 'Embed secret' : 'Extract secret'}
          </button>
          {operation === 'embed' && isExperimental(technique) && expEstimate && !expProgress && expEstimate.seconds > 0 && (
            <div className="steg-hint">Takes roughly {expEstimate.seconds < 60 ? `${expEstimate.seconds} s` : `${Math.round(expEstimate.seconds / 60)} min`} on this image{expEstimate.fast ? ' (fast setting chosen for its size)' : ''}.</div>
          )}
          {expProgress != null && (
            <div className="steg-hint">Embedding... {Math.round(expProgress * 100)}% <button type="button" className="steg-upload steg-inline-btn" onClick={() => { if (expJobRef.current && expJobRef.current.cancel) expJobRef.current.cancel(); }}>Cancel</button></div>
          )}
          {operation === 'embed' && overRec && (
            <div className="steg-hint steg-large">
              The secret ({overRec.size.toLocaleString()} bytes) is above the recommended {overRec.rec.toLocaleString()} bytes for invisible changes on this image{overRec.ssim ? ` (SSIM at the recommended fill ${overRec.ssim.toFixed(3)}${overRec.png ? `, output about ${fmtSize(overRec.png)}` : ''})` : ''}: visible changes are likely and the file grows.
              {' '}<button type="button" className="steg-upload steg-inline-btn" onClick={() => { confirmOverRef.current = true; setOverRec(null); doEmbed(); }}>Continue</button>
              {' '}<button type="button" className="steg-upload steg-inline-btn" onClick={() => setOverRec(null)}>Cancel</button>
            </div>
          )}

          {hasResult && operation === 'embed' && (
            <div className="steg-actions-row steg-result">
              <button className="steg-download" onClick={download}>
                <Download size={15} /> Save {resultRef.current?.filename}
              </button>
              <button className="steg-upload steg-inline-btn" onClick={() => { const r = resultRef.current; if (!r) return; lastEmbedRef.current = r; setOperation('analyze'); reset(); analyzeFile(new File([r.blob], r.filename, { type: r.blob.type })); }}>
                <FileSearch size={15} /> Analyze the output
              </button>
            </div>
          )}
        </div>
      </div>

      {info && !error && <div className="steg-info"><CheckCircle size={14} /> {info}</div>}
      {error && <div className="steg-error"><AlertTriangle size={14} /> {error}</div>}
      {operation === 'extract' && extractFail === 'nothing' && (
        <div className="steg-actions-row steg-after">
          {carrierKind === 'image' && <button className="steg-upload steg-inline-btn" onClick={extractAllTechniques} disabled={loading}>Try all techniques</button>}
          {fileBytesRef.current && <button className="steg-upload steg-inline-btn" onClick={analyzeLoadedFile} disabled={loading}>Run everything</button>}
        </div>
      )}
      {operation === 'extract' && tryAll && (
        <ul className="steg-tryall">
          {tryAll.results.map((r) => <li key={r.technique} className={r.ok ? 'ok' : ''}>{r.technique.replace(/_/g, ' ')}: {r.note}</li>)}
        </ul>
      )}
      <div className="mobile-bar steg-mbar">
        <button type="button" className="mobile-bar-btn primary" onClick={runMobileAction} disabled={loading || (fileMeta && carrierKind !== 'file' && !carrierRef.current)}>
          {loading ? 'Working...' : operation === 'embed' ? 'Embed secret' : 'Extract secret'}
        </button>
      </div>
      </>)}

    </div>
    </StegMobileContext.Provider>
    </PasswordProvider>
  );
};

export default MediaSteganography;
