/**
 * Analyzer registry for the Steganography Analyze view.
 *
 * 1) Tabs: each workspace renders its built-in tabs followed by any tab
 *    registered with registerAnalyzer(kind, { id, label, render(ctx), applies? }).
 *
 * 2) Library analysers by declaration (like the File Analyzer's analyzerSpecs):
 *    { id, title, kinds, modules: ['stegpixel/x.js'], fns: ['fnName', 'altName'],
 *      input: 'img' | 'bytes' | 'wav' | 'text', args?: [...extra],
 *      applies?(ctx), summarize?(result, ctx) -> { evidence: [...], headline, artefact? },
 *      (evidence kinds and the one evidence -> verdict mapping live in lib/stegformats/verdict.js;
 *       a summarize never chooses a level or score itself),
 *      render?: renderer key (see StegoLibPanels), lib?: true to also get a card
 *      in the workspace's "More analysers" tab, report?: false to skip the
 *      one-click report }.
 *    Modules load lazily (in a worker for the report); a missing module or
 *    function simply hides the analyser.
 *
 * ctx = { kind, format, bytes, name, img?, wavBytes?, text?, lossy? }
 */
import { verifiedText, dictionaryScore, FLAG_RE, validatePayload, validateText, leadingText, detectMagic } from '../lib/stegformats/sniff.js';
import { ev, EVIDENCE as E } from '../lib/stegformats/verdict.js';
import { accountedRanges } from '../lib/stegformats/accounted.js';

export const ANALYZERS = { image: [], audio: [], video: [], text: [], file: [] };

export function registerAnalyzer(kind, def) {
  if (!ANALYZERS[kind]) ANALYZERS[kind] = [];
  const list = ANALYZERS[kind];
  const i = list.findIndex((d) => d.id === def.id);
  if (i >= 0) list[i] = def; else list.push(def);
}

/** Built-in tabs + registered ones, filtered by applies(ctx). */
export function tabsFor(kind, builtIn, ctx) {
  return [...builtIn, ...(ANALYZERS[kind] || [])].filter((t) => { try { return !t.applies || t.applies(ctx); } catch (e) { return false; } });
}

// --- lazy module access on the main thread ---------------------------------
const MODULES = {
  ...import.meta.glob('../lib/steganography/*.js'),
  ...import.meta.glob('../lib/stegformats/*.js'),
  ...import.meta.glob('../lib/forensics/*.js'),
  ...import.meta.glob('../lib/stegjpeg/*.js'),
  ...import.meta.glob('../lib/stegpixel/*.js'),
  ...import.meta.glob('../lib/stegdetect/*.js'),
  ...import.meta.glob('../lib/stegaudio/*.js'),
};
export const moduleAvailable = (p) => !!MODULES[`../lib/${p}`];
export async function resolveFn(spec) {
  for (const p of spec.modules) {
    const l = MODULES[`../lib/${p}`];
    if (!l) continue;
    try { const m = await l(); const f = spec.fns.map((n) => m[n]).find((x) => typeof x === 'function'); if (f) return f; } catch (e) { /* broken module: skip */ }
  }
  return null;
}

// --- declarations -----------------------------------------------------------
const pct = (v) => `${(v * 100).toFixed(1)}%`;

const stat = (above, text, extra = {}) => ev(E.STATISTIC, text, { above: !!above, ...extra });
const note = (text) => ev(E.NOTE, text);
/** Evidence for bytes an extractor produced: a validated file, flag / dictionary text, else a note. */
function extractedEvidence(data, label) {
  if (!data || !data.length) return note(`${label}: nothing`);
  const m = detectMagic(data);
  if (m && !m.weak) return validatePayload(m.name, data).ok ? ev(E.VALIDATED, `${label}: ${m.name}`) : note(`${label}: ${m.name} signature that does not validate`);
  const lead = leadingText(data);
  const t = validateText(lead, { atStart: true });
  return t.ok ? ev(E.FLAG, `${label}: ${t.why}`) : note(`${label}: ${t.why}`);
}
/** DCT extraction rows (jpegReport.rankPayload): a library-verified recovery is a known format. */
function dctEvidence(top) {
  if (!top || top.score < 30) return [];
  if (/payload recovered|embedded file|"jsteg" header/.test(top.why || '')) return [ev(E.OWN, `${top.label}: ${top.why}`)];
  return [extractedEvidence(top.data, top.label)];
}

const ownSummary = (r) => (r.found.length
  ? { evidence: [ev(E.OWN, 'verified embed of this tool')], headline: r.found.map((f) => `${f.technique}${f.password ? ` (password "${f.password}")` : ''}: ${f.preview.slice(0, 80)}`).join(' | '), artefact: { bytes: r.found[0].data, name: r.found[0].kind === 'file' ? r.found[0].name : 'own_payload.txt' } }
  : { evidence: [], headline: `nothing from this tool's Embed mode (${r.tried} attempt${r.tried === 1 ? '' : 's'}${r.capped ? ', first 500 passwords' : ''})${r.codedNote ? `; ${r.codedNote} (tried the empty password${r.codedCapped ? ' and the first 20 list passwords' : ' and the list'})` : ''}${r.notTried && r.notTried.length ? `; not tried: ${r.notTried.join(', ')} - spread spectrum is not detectable blindly` : ''}` });

const isJpeg = (c) => /JPEG/i.test(c.format || '');
// Calibration note of the re-embedding test (lib/stegdetect/jpegReembed.js); measured values, see the module tests.
const REEMBED_CAL = 'no clean JPEG of 959 measured falls below it, lowest 0.78';

export const LIB_ANALYZERS = [
  // Embed mode writes lossless PNG; a JPEG cannot hold its pixel-domain payloads.
  { id: 'ownImage', title: "This tool's own embedding", kinds: ['image'], modules: ['stegformats/ownReport.js'], fns: ['ownImageExtractAll', 'ownImageExtract'], input: 'img', needsPasswords: true, applies: (c) => !isJpeg(c), summarize: ownSummary },
  { id: 'ownJpeg', title: "This tool's own embedding", kinds: ['image'], modules: ['stegformats/ownReport.js'], fns: ['ownJpegExtract'], input: 'bytes', needsPasswords: true, applies: (c) => isJpeg(c), summarize: ownSummary },
  { id: 'ownAudio', title: "This tool's own embedding", kinds: ['audio'], modules: ['stegformats/ownReport.js'], fns: ['ownAudioExtract'], input: 'wav', applies: (c) => !c.lossy || c.format === 'WAV', summarize: ownSummary },
  // Images
  // Spatial LSB statistics are meaningless on JPEG-decoded pixels (DCT detectors apply there).
  // A statistic alone is never a Hit: at most "Worth a look".
  { id: 'detect', title: 'Statistical LSB detection', kinds: ['image'], modules: ['steganography/steganalysis.js'], fns: ['stegoDetectData'], input: 'img', applies: (c) => !isJpeg(c),
    // LSB replacement moves RS and SPA together. One strong estimator with the other near zero is reported as
    // "estimators disagree" (Worth a look) unless the image explains it: partial transparency on most pixels
    // (the clean dahlia_rgba.png: RS 0, SPA 23%) or a palette-like image.
    summarize: (r, c = {}) => {
      const agree = Math.min(r.rs, r.spa) >= 0.03 && Math.abs(r.rs - r.spa) <= 0.5 * Math.max(r.rs, r.spa);
      const explained = (() => { const d = c.img && c.img.data; if (!d) return null; const n = d.length / 4; let partial = 0; const cols = new Set(); for (let i = 0; i < n; i++) { const a = d[i * 4 + 3]; if (a > 0 && a < 255) partial++; if (cols.size <= 256) cols.add((d[i * 4] << 16) | (d[i * 4 + 1] << 8) | d[i * 4 + 2]); } return partial > n * 0.5 ? 'partial transparency on most pixels' : cols.size <= 256 ? 'palette-like image' : null; })();
      const cal = 'rate corpus 5-100%, clean corpora 1-5';
      if (r.level === 'detected' && agree) return { evidence: [stat(true, 'RS and SPA agree', { value: r.combinedRate, calibration: cal })], headline: `Likely LSB embedding - score ${r.score}/6, estimated rate at least ${pct(r.combinedRate)} (lower bound)` };
      if (r.level === 'detected') return explained ? { evidence: [stat(false, `estimators disagree, explained by ${explained}`)], headline: `Estimators disagree (RS ${pct(r.rs)}, SPA ${pct(r.spa)}) - explained by ${explained}; score ${r.score}/6` } : { evidence: [stat(true, 'estimators disagree', { calibration: cal })], headline: `Worth a look: estimators disagree (RS ${pct(r.rs)}, SPA ${pct(r.spa)}) - score ${r.score}/6` };
      return { evidence: [stat(false, r.level)], headline: `${r.level !== 'clean' ? `Possible embedding (RS ${pct(r.rs)}, SPA ${pct(r.spa)})` : 'No LSB signature'} - score ${r.score}/6` };
    } },
  { id: 'lsbSweep', title: 'LSB sweep (bit / channel / order)', kinds: ['image'], modules: ['stegformats/report.js'], fns: ['lsbSweep'], input: 'img', applies: (c) => !isJpeg(c),
    // A 1-byte "length-prefixed text" is noise: extracted bytes count only when they validate (file) or read as text (>= 8 chars, flag / words).
    summarize: (r) => (r.hits.length ? { evidence: r.hits.slice(0, 12).map((h) => extractedEvidence(h.data, h.label)), artefact: r.hits[0].data ? { bytes: r.hits[0].data, name: `lsb_${r.hits[0].label.replace(/[^a-z0-9]+/gi, '_')}.bin` } : null, headline: `${r.hits.length} of ${r.tested} combinations meaningful; best ${r.hits[0].label}: ${r.hits[0].finding} - "${r.hits[0].preview.slice(0, 60)}"` } : { evidence: [], headline: `nothing readable in ${r.tested} combinations` }) },
  { id: 'chunks', title: 'Container chunks / CRC', kinds: ['image', 'audio'], applies: (c) => c.kind === 'image' || /^WAV/i.test(c.format || ''), modules: ['steganography/stegFormats.js'], fns: ['chunkInspectData'], input: 'bytes',
    summarize: (r) => (!r ? { evidence: [], headline: 'no chunk parser for this format' } : { evidence: [...(r.badCrc ? [ev(E.FAILED, `${r.badCrc} chunk CRC(s) do not match`)] : []), ...(r.texts && r.texts.length ? [note('text chunks')] : [])], headline: `${r.format}: ${r.items.length} chunks${r.badCrc ? `, ${r.badCrc} bad CRC` : ''}${r.texts && r.texts.length ? `, ${r.texts.length} text chunk(s): ${r.texts.map((t) => `${t.key}=${String(t.value).slice(0, 40)}`).join('; ')}` : ''}` }) },
  { id: 'exif', title: 'Metadata', kinds: ['image'], modules: ['forensics/forensicsOps.js'], fns: ['exifRows'], input: 'bytes',
    summarize: (r) => ({ evidence: [note('metadata')], /* flags inside it are caught by the shared flag check */ headline: r.rows.length ? `${r.rows.length} fields${r.gps ? `, GPS ${r.gps.latitude.toFixed(5)}, ${r.gps.longitude.toFixed(5)}` : ''}` : 'no metadata' }) },
  // Audio / video containers
  { id: 'media', title: 'Container structure', kinds: ['audio', 'video'], applies: (c) => !/^WAV/i.test(c.format || ''), modules: ['stegformats/containers.js'], fns: ['mediaStructure'], input: 'bytes',
    // Declared media (pictures, cover art, attachments) are listed, not scored: "Declared objects" checks each one.
    // Blocks the format allows (APPLICATION, uuid, pictures, attachments) are notes; only filler that is not filler
    // and failing page CRCs are failed checks. Their content is judged by "Declared objects".
    summarize: (r) => { if (!r) return { evidence: [], headline: 'no parser for this container' }; const failed = (x) => /^Non-zero|^(free|skip|wide) box/.test(x.label); const bad = (r.regions || []).filter(failed), rest = (r.regions || []).filter((x) => !failed(x)); return { evidence: [...bad.map((x) => ev(E.FAILED, x.label)), ...(r.badCrc ? [ev(E.FAILED, `${r.badCrc} page(s) with a bad CRC`)] : []), ...rest.map((x) => note(x.label))], headline: `${r.format}: ${r.items.length} entries${bad.length ? `; filler that is not filler: ${bad.map((x) => x.label).join(', ')}` : ''}${rest.length ? `; blocks: ${rest.map((x) => x.label).slice(0, 6).join(', ')}` : ''}${r.texts && r.texts.length ? `; ${r.texts.length} tag(s)` : ''}` }; } },
  { id: 'audioLsb', title: 'Sample LSB statistics', kinds: ['audio'], modules: ['stegformats/report.js'], fns: ['audioLsbReport'], input: 'wav', applies: (c) => !c.lossy,
    // A statistic alone is never a Hit: at most "Worth a look".
    summarize: (r) => { const na = r.channels.every((c) => c.applicable === false); const d = r.channels.filter((c) => c.level === 'detected'); return { evidence: [stat(!na && d.length > 0, 'small-amplitude pair test', { threshold: 0.86, calibration: 'clean audio >= 0.888' })], headline: na ? `not applicable - ${r.channels[0].reason}` : r.channels.map((c) => `ch${c.channel + 1} ${c.applicable === false ? 'n/a' : c.level}`).join(', ') }; } },
  { id: 'dtmf', title: 'DTMF tones', kinds: ['audio'], modules: ['steganography/stegFormats.js'], fns: ['dtmfDecode'], input: 'swav', applies: () => !moduleAvailable('stegaudio/index.js'),
    summarize: (r) => { const m = /DTMF digits:\s*(.*)/.exec(String(r)); const v = m ? m[1].replace(/[^0-9A-D*#]/g, '') : ''; return { evidence: v.length >= 3 ? [ev(E.DECODED, `DTMF digits ${v}`)] : [], headline: v ? `digits ${v}` : 'no DTMF' }; } },
  { id: 'morse', title: 'Morse code', kinds: ['audio'], modules: ['steganography/stegFormats.js'], fns: ['morseAudioDecode'], input: 'swav', applies: () => !moduleAvailable('stegaudio/index.js'),
    summarize: (r) => { const m = /Morse decode:\s*(.*)/.exec(String(r)); const v = m ? m[1].trim() : ''; return { evidence: v && validateText(v).ok ? [ev(E.DECODED, 'Morse decoded to words')] : [], headline: v || String(r).slice(0, 80) }; } },
  // Every kind
  { id: 'trailing', title: 'Data after the end', kinds: ['image', 'audio', 'video', 'file'], modules: ['stegformats/report.js'], fns: ['trailingReport'], input: 'bytes',
    summarize: (r) => (r.found ? { evidence: [r.validated ? ev(E.VALIDATED, `${r.validated} after the end`) : r.flag ? ev(E.FLAG, 'flag after the end') : r.data && validateText(leadingText(r.data)).ok ? ev(E.FLAG, 'readable text after the end') : ev(E.UNDECLARED, 'bytes after the end', { size: r.length, entropy: r.entropy, printable: r.printable })], headline: `${r.length} bytes after the ${r.format} end (offset ${r.offset})${r.magic ? `: ${r.magic}` : ''} - "${r.head.slice(0, 50)}"`, artefact: r.data ? { bytes: r.data, name: 'after_end.bin' } : null } : { evidence: r.accounted && r.accounted.length ? [note('declared trailer')] : [], headline: `${r.note || `nothing after the ${r.format} end`}${r.accounted && r.accounted.length ? ` (structure after the image: ${r.accounted.map((x) => x.role).join('; ')})` : ''}` }) },
  { id: 'appended', title: 'Appended-data container (this tool)', kinds: ['image', 'audio', 'video', 'file', 'text'], modules: ['steganography/appendedData.js'], fns: ['appendExtractBytes'], input: 'bytes',
    summarize: (r) => ({ evidence: [ev(E.OWN, "this tool's appended container")], headline: `payload of ${r.length} bytes`, artefact: { bytes: r, name: 'appended_payload.bin' } }), errorIsClean: true },
  // Objects the container itself accounts for (EXIF thumbnail, TIFF header, MPF images, ICC...) are structure, not findings.
  // Accounted means explained, not trusted: every declared object is checked for its declared role.
  { id: 'structAudit', title: 'Declared objects (plausibility)', kinds: ['image', 'audio', 'video', 'file'], howto: 'Every object the container declares (thumbnails, secondary images, ICC, XMP, comments, text and private chunks, tag frames, cover art, attachments, package parts) is checked for its declared role; RIFF chunk layout, ID3 padding, FLAC seek tables and ZIP package structure are checked too. Not checked: plain text in legitimate text fields (comments, tags, XMP properties, ICC text tags, Photoshop names), PNG row-filter choices, unused palette entries, cue / loop point values, and single private objects under 4 KB.', modules: ['stegformats/structureAudit.js'], fns: ['structureAudit'], input: 'bytes',
    summarize: (r) => { const f = r.findings[0]; return { evidence: r.findings.map((x) => ev(x.kind, x.text, { size: x.size, entropy: x.entropy })), headline: r.findings.length ? r.findings.slice(0, 3).map((x) => x.text).join(' | ') : `${r.objects.length} declared object${r.objects.length === 1 ? '' : 's'} checked, all fit their role`, artefactRange: f && f.offset != null && f.length ? { offset: f.offset, length: f.length, name: `object_${f.offset}.bin` } : null }; } },
  { id: 'alphaZero', title: 'Color under transparent pixels', kinds: ['image'], modules: ['stegformats/structureChecks.js'], fns: ['alphaZeroCheck'], input: 'img', applies: (c) => !isJpeg(c),
    summarize: (r) => (!r.applicable ? { evidence: [], headline: `not applicable: ${r.why}` } : { evidence: [stat(r.suspicious, 'color entropy under alpha 0', { value: r.entropy, threshold: 7.5, calibration: 'clean corpora max 7.48' })], headline: `${r.transparent.toLocaleString()} fully transparent pixels: color entropy ${r.entropy.toFixed(2)} bits/byte, neighbour difference ${r.meanNeighbourDiff.toFixed(1)}${r.suspicious ? ' - random-looking color data where nothing is visible' : ' - matte or continuous color (normal for exports)'}` }) },
  { id: 'carve', title: 'Embedded files', kinds: ['image', 'audio', 'video', 'file', 'text'], modules: ['stegformats/report.js'], fns: ['carveReport'], input: 'bytes',
    summarize: (r, c = {}) => { const inner = r.found.filter((h) => !(/PNG/i.test(c.format || '') && /zlib/i.test(h.type))); const f = inner[0]; const st = r.structure.length ? ` (structure: ${r.structure.slice(0, 3).map((h) => `${h.type} at ${h.offset} - ${h.role}`).join('; ')})` : '';
      const evid = inner.map((h) => { const d = c.bytes ? c.bytes.subarray(h.offset, h.length ? h.offset + h.length : c.bytes.length) : null; return d && validatePayload(h.type, d).ok ? ev(E.VALIDATED, `${h.type} at ${h.offset}`) : ev(E.UNDECLARED, `${h.type} signature at ${h.offset} that does not validate`, { size: h.length || 0, entropy: 0 }); });
      return { evidence: [...evid, ...r.structure.slice(0, 3).map((h) => note(`${h.type} - ${h.role}`))], headline: inner.length ? inner.map((h) => `${h.type} at ${h.offset} (${h.length} B)`).join(', ') + st : `no unaccounted embedded files${st}`, artefactRange: f && f.length ? { offset: f.offset, length: f.length, name: `embedded_${f.offset}.${(f.type || 'bin').toLowerCase().replace(/[^a-z0-9]/g, '')}` } : null }; } },
  // Base64-looking runs inside sample / compressed image data are not findings: only flags and PEM count there.
  { id: 'strings', title: 'Interesting strings', kinds: ['image', 'audio', 'video', 'file'], modules: ['stegformats/report.js'], fns: ['interestingStrings'], input: 'bytes',
    summarize: (r, c = {}) => { const media = ['image', 'audio', 'video'].includes(c.kind); const strong = r.hits.filter((h) => h.kind === 'flag-like' || h.kind === 'PEM block'); const b64 = media ? [] : r.hits.filter((h) => h.kind === 'long base64'); const shown = media ? strong : r.hits; return { evidence: [...strong.map((h) => ev(h.kind === 'PEM block' ? E.VALIDATED : E.FLAG, `${h.kind}: ${h.text.slice(0, 40)}`)), ...b64.map((h) => note(`long base64: ${h.text.slice(0, 20)}`))], headline: shown.length ? shown.slice(0, 4).map((h) => `${h.kind}: ${h.text.slice(0, 50)}`).join(' | ') : `${r.total} strings, none stand out` }; } },
  // Text
  { id: 'unicode', title: 'Invisible Unicode', kinds: ['text'], modules: ['security/unicodeStego.js'], fns: ['unicodeStegoDetect'], input: 'text',
    summarize: (r) => ({ evidence: [stat(/^- /m.test(String(r)), 'invisible characters outside legitimate use')], headline: String(r).split('\n').slice(0, 3).join(' ') }) },
];

// stegpixel library (via worker-friendly wrappers in stegformats/pixelReport.js)
const pxImage = (c) => moduleAvailable('stegpixel/bitExtract.js') && /PNG|BMP|GIF|TIFF/i.test(c.format || '');
LIB_ANALYZERS.push(
  { id: 'pxTools', title: 'Known embedding formats', kinds: ['image'], modules: ['stegformats/pixelReport.js'], fns: ['pxTools'], input: 'bytes', applies: pxImage,
    summarize: (r) => (r.filter((f) => f.confidence !== 'possible').length ? { evidence: r.filter((f) => f.confidence !== 'possible').map((f) => (f.confidence === 'certain' ? ev(E.OWN, `${f.tool} header verified`) : stat(true, `${f.tool} header without verification`))), headline: r.filter((f) => f.confidence !== 'possible').map((f) => `${f.tool} (${f.confidence}${f.length != null ? `, ${f.length} B` : ''})${f.preview ? `: "${f.preview.slice(0, 40)}"` : ''}`).join(' | '), artefact: (() => { const f = r.find((x) => x.confidence !== 'possible' && x.data); return f ? { bytes: f.data, name: 'known_format_payload.bin' } : null; })() } : { evidence: [], headline: r.length ? `no confirmed header (${r.length} weak size-tag candidate${r.length === 1 ? '' : 's'})` : 'no known header or signature' }) },
  { id: 'pxSweep', title: 'Bit-field sweep (rows and columns)', kinds: ['image'], modules: ['stegformats/pixelReport.js'], fns: ['pxSweep'], input: 'bytes', applies: pxImage,
    summarize: (r) => (r.hits.length ? { artefact: r.hits[0].data ? { bytes: r.hits[0].data, name: `bitfield_${r.hits[0].title.replace(/[^a-z0-9]+/gi, '_')}.bin` } : null, artefact2: r.hits[0].payload ? { bytes: r.hits[0].payload, name: `bitfield_${r.hits[0].title.replace(/[^a-z0-9]+/gi, '_')}_payload.bin` } : null, evidence: r.hits.slice(0, 8).map((h) => extractedEvidence(h.payload || h.data, h.title)), headline: `${r.hits.length} hit${r.hits.length === 1 ? '' : 's'} of ${r.total}; best ${r.hits[0].title} (${(r.hits[0].labels || []).join(', ')}): "${r.hits[0].preview.slice(0, 50)}"` } : { evidence: [], headline: `nothing scored in ${r.total} configurations` }) },
  { id: 'pxDetect', title: 'Fusion and WS estimates', kinds: ['image'], modules: ['stegformats/pixelReport.js'], fns: ['pxDetect'], input: 'bytes', applies: pxImage,
    summarize: (r) => ({ evidence: [stat(r.fusionAbove && r.wsAbove, 'fusion and WS both above their calibrated cuts', { value: r.fusion, threshold: r.fusionThreshold })], headline: `fusion ${(r.fusion * 100).toFixed(1)}% (cut ${(r.fusionThreshold * 100).toFixed(1)}%), WS ${(r.ws * 100).toFixed(1)}% (cut ${(r.wsThreshold * 100).toFixed(0)}%)${r.fusionAbove ? `, at least about ${r.estimatedBytes} bytes (lower bound)` : ''}` }) },
  // +-1 (LSB matching) leaves the pair tests above blind; calibrated adjacency HCF-COM sees strong +-1 embedding.
  { id: 'hcfAdj', title: '+-1 embedding (adjacency HCF-COM)', kinds: ['image'], howto: 'Plus/minus one embedding (LSB matching) smooths the histogram of neighbouring pixel pairs; the ratio compares it with a half-size copy of the same image. Threshold 0.79 sits below every clean lossless image of the calibration set (lowest 0.81). This test is weak: full-rate +-1 embedding was flagged on 7 of 12 test images and half-rate on none, so "Nothing" here does not mean the image is clean.', modules: ['stegformats/hcf.js'], fns: ['hcfAdjacency'], input: 'img', applies: (c) => !isJpeg(c),
    summarize: (r) => (!r.applicable ? { evidence: [], headline: `not applicable: ${r.why}` } : { evidence: [stat(r.below, 'calibrated adjacency HCF-COM below threshold', { value: r.ratio, threshold: r.threshold, calibration: '19 clean lossless images, lowest 0.81' })], headline: `calibrated ratio ${r.ratio.toFixed(3)} (threshold ${r.threshold}; clean images 0.81 and above)${r.below ? ' - pair histogram smoothed like +-1 embedding' : ' - no +-1 signature (strong embedding only)'}` }) },
  { id: 'pxStructure', title: 'Format hiding places', kinds: ['image'], modules: ['stegformats/pixelReport.js'], fns: ['pxStructure'], input: 'bytes', applies: pxImage,
    // Notes about bytes the format itself declares (e.g. the ICC profile after a BMP V5 pixel array) are structure.
    summarize: (r, c = {}) => { const acc = c.bytes ? accountedRanges(c.bytes) : { ranges: [], logicalEnd: null }; const explained = (n) => { const m = /(\d+) bytes after the pixel array/.exec(n); return m && acc.logicalEnd != null && acc.ranges.some((x) => /ICC profile/.test(x.role)) && c.bytes.length <= acc.logicalEnd; }; const notesF = r.notes.filter((n) => !explained(n)), notesE = r.notes.filter(explained); return ({ evidence: [...notesF.map((n) => ev(E.FAILED, n)), ...notesE.map((n) => note(`${n} (declared ICC profile)`)), ...(r.info || []).map((n) => note(n))], headline: notesF.length ? notesF.join(' | ') : `${r.format}: no unused areas carry data${notesE.length ? ` (${notesE.join('; ')}: declared ICC profile)` : ''}${r.info && r.info.length ? ` (info: ${r.info.join('; ')})` : ''}` }); } },
  { id: 'pxPiet', title: 'Piet program', kinds: ['image'], modules: ['stegformats/pixelReport.js'], fns: ['pxPiet'], input: 'bytes', applies: pxImage,
    summarize: (r) => ({ evidence: [stat(r.likelyPiet, 'Piet codel structure')], headline: r.likelyPiet ? `looks like a Piet program (codel ${r.codelSize}px, ${r.coloursUsed} colors) - run it in the Piet tab` : 'not a Piet program' }) },
  { id: 'audioQuick', title: 'Audio signals and samples', kinds: ['audio'], modules: ['stegaudio/index.js'], fns: ['audioQuickScan'], input: 'wav',
    summarize: (r0) => {
      // Evidence per library item: decoded text must validate (flag / words) to count as a payload; detections
      // of signals are statistics (Worth a look at most); a recognised container header is a known format.
      const evOf = (x) => {
        if (x.id === 'morse') { const t = x.headline.replace(/\([\d.]+ WPM\)\s*$/, ''); const d = dictionaryScore(t); return x.score && (FLAG_RE.test(t) || (d.words >= 2 && d.ratio >= 0.5)) ? ev(E.DECODED, 'Morse decoded to words') : null; }
        if (x.id === 'lsb') { const q = (/"([\s\S]*)"\s*$/.exec(x.headline) || [])[1] || ''; return validateText(q).ok ? ev(E.FLAG, 'sample-LSB text') : x.score >= 40 ? stat(true, 'sample-LSB signature') : null; }
        if (x.id === 'dtmf') { const d = ((/digits\s+(\S+)/.exec(x.headline) || [])[1] || '').replace(/[^0-9A-D*#]/g, ''); return d.length >= 4 ? ev(E.DECODED, `DTMF digits ${d}`) : d.length === 3 ? stat(true, 'short DTMF sequence') : null; }
        if (x.id === 'sstv') return x.score >= 80 ? ev(E.DECODED, 'SSTV VIS header') : null;
        if (x.id === 'fsk') { const q = (/:\s*([\s\S]*)$/.exec(x.headline) || [])[1] || ''; return x.score >= 80 && validateText(q).ok ? ev(E.DECODED, 'modem message with valid framing') : x.score >= 40 ? stat(true, 'modem tones with valid framing, content not readable') : null; }
        if (x.id === 'band' || x.id === 'levels') return null;
        if (x.id === 'deepsound' && x.score >= 80) return ev(E.OWN, 'DeepSound header');
        return x.score >= 40 ? stat(true, x.title) : null;
      };
      const r = r0.map((x) => ({ ...x, e: evOf(x) })).map((x) => (x.id === 'deepsound' ? { ...x, title: 'DeepSound (password-protected audio container)' } : x));
      const shown = r.filter((x) => x.e);
      return { evidence: shown.map((x) => x.e), headline: shown.length ? shown.slice(0, 4).map((x) => `${x.title}: ${x.headline}`).join(' | ') : 'no signal, carrier, LSB or container signature' }; } },
  { id: 'midi', title: 'MIDI events and channels', kinds: ['file'], modules: ['stegaudio/index.js'], fns: ['parseMidi'], input: 'bytes', applies: (c) => c.format === 'MIDI',
    // Text meta events (track name, lyrics, copyright, marker), note-on velocity 0 (= note-off) and short
    // system-exclusive setup messages are ordinary MIDI; only large sysex payloads are worth a look.
    summarize: (r) => { const sx = (r.sysex || []).reduce((a, x) => a + ((x.data && x.data.length) || x.length || 0), 0); return ({ evidence: [...(r.texts && r.texts.length ? [note('text events')] : []), ...(r.zeroVelocityOrphans ? [note('note-on with velocity 0')] : []), ...(sx ? [stat(sx > 1024, `${sx} bytes of system-exclusive data`)] : [])], headline: `${r.ntracks} tracks, ${r.notes.length} notes, ${r.texts.length} text events${r.texts.length ? `: ${r.texts.slice(0, 3).map((t) => t.text).join(' | ').slice(0, 80)}` : ''}` }); } },
  { id: 'tracker', title: 'Tracker module texts', kinds: ['file'], modules: ['stegaudio/index.js'], fns: ['parseTracker'], input: 'bytes', applies: (c) => /module$/.test(c.format || ''),
    summarize: (r) => ({ evidence: [...(r.trailing && r.trailing.length ? [ev(E.FAILED, 'data after the module end')] : []), ...(r.texts.length ? [note('sample / pattern texts')] : [])], headline: `${r.format}: ${r.texts.map((t) => t.text).filter(Boolean).join(' / ').slice(0, 120)}` }) },
  { id: 'jpegStructure', title: 'JPEG structure', kinds: ['image'], modules: ['stegformats/jpegReport.js'], fns: ['jpegStructureSummary'], input: 'bytes', applies: (c) => c.format === 'JPEG' && moduleAvailable('stegjpeg/ops.js'),
    summarize: (r) => ({ evidence: [...r.notes.filter((n) => !/^comment:/.test(n)).map((n) => ev(E.FAILED, n)), ...(r.info || []).map((n) => note(n))], headline: `${r.frame || ''}${r.quality != null ? `, quality ~${r.quality}` : ''}${r.notes.length ? ` - ${r.notes.join(' | ')}` : ''}${r.info && r.info.length ? ` (info: ${r.info.join('; ')})` : ''}` }) },
  // Only the chi-square pair test is a finding (Worth a look); double compression, thumbnail comparison and
  // calibration estimates are information (they flag normal camera / re-saved files).
  { id: 'jpegDetect', title: 'DCT detectors', kinds: ['image'], howto: 'Only the chi-square pair test counts towards the verdict (sequential DCT LSB). Seeded random-walk DCT schemes are tested by the separate re-embedding test.', modules: ['stegformats/jpegReport.js'], fns: ['jpegDetectors'], input: 'bytes', applies: (c) => c.format === 'JPEG' && moduleAvailable('stegjpeg/ops.js'),
    summarize: (r) => { const res = r.results || []; const chi = res.filter((x) => x.verdict === 'likely' && /chi_square|jsteg_pairs/.test(x.id)); const info = res.filter((x) => x.verdict !== 'nothing found' && !chi.includes(x)); return { evidence: [stat(chi.length > 0, 'chi-square pair test'), ...info.map((x) => note(x.name))], headline: chi.length ? `chi-square pair test: ${chi[0].detail ? String(chi[0].detail).slice(0, 80) : 'equalised pairs'}` : `nothing found (not proof of a clean file)${info.length ? ` - info: ${info.map((x) => x.name).join(', ')}` : ''}` }; } },
  // Seeded random-walk DCT schemes keep the histogram exact (pair tests are blind); the re-embedding test sees the
  // blockiness they add. A statistic: at most "Worth a look".
  { id: 'jpegReembed', title: 'Random-walk DCT re-embedding test', kinds: ['image'], tip: 'Blockiness attack on seeded random-walk DCT embedding (OutGuess-type, Fridrich, Goljan and Hogea 2002)',
    howto: 'A test message is embedded again into the image and into a cropped, recompressed copy of it (which carries no payload); the ratio of the two blockiness increases is near 1 for clean JPEGs and falls when the image already holds a random-walk payload. The threshold is set for the false-alarm rate stated in the result on clean JPEGs (camera files, re-saved files and files rewritten by the scheme with a 1-byte message). Limits: only the seeded random-walk family; weak below about half of the capacity; JPEGs under 256 px or with few usable coefficients are not applicable; images over 4 MP are measured on a central window.',
    modules: ['stegdetect/jpegReembed.js'], fns: ['reembedReport'], input: 'bytes', applies: (c) => c.format === 'JPEG',
    summarize: (r) => (!r.applicable ? { evidence: [], headline: `not applicable: ${r.why}` } : { evidence: [stat(r.below, 're-embedding ratio below the calibrated threshold', { value: r.ratio, threshold: r.threshold, calibration: REEMBED_CAL })], headline: `re-embedding ratio ${r.ratio.toFixed(2)} (threshold ${r.threshold}; ${REEMBED_CAL})${r.below ? `; most consistent with: seeded random-walk DCT embedding${r.ratio < 0.35 ? ' near full capacity' : ' at roughly half capacity or more'}` : ''}` }) },
  { id: 'jpegExtract', title: 'Extract from DCT (all schemes)', kinds: ['image'], modules: ['stegformats/jpegReport.js'], fns: ['jpegReportExtract'], input: 'bytes', needsPasswords: true, applies: (c) => c.format === 'JPEG' && moduleAvailable('stegjpeg/ops.js'),
    summarize: (r) => { const top = r[0]; return top && top.score >= 30 ? { evidence: dctEvidence(top), headline: `${top.label}${top.password ? ` (password "${top.password}")` : ''}${top.preview ? `: "${top.preview}"` : ''} - ${top.why}`, artefact: top.data ? { bytes: top.data, name: top.filename || `${({ jsteg_magic: 'jsteg_header', jsteg: 'jsteg', f5: 'f5', outguess: 'outguess', steghide: 'steghide', dct_lsb: 'raw_dct' })[top.scheme] || 'dct'}_payload.bin` } : null } : { evidence: [], headline: 'no scheme produced a parsable payload with the empty password / list' }; } },
  { id: 'embeddedJpeg', title: 'Embedded JPEGs (DCT extract + detectors)', kinds: ['image', 'audio', 'video'], modules: ['stegformats/jpegReport.js'], fns: ['embeddedJpegReport'], input: 'bytes', needsPasswords: true, applies: () => moduleAvailable('stegjpeg/ops.js'),
    summarize: (r) => { const hit = r.find((x) => x.top && x.top.score >= 80), chi = r.find((x) => x.chi); if (!r.length) return { evidence: [], headline: 'no embedded JPEG (thumbnail, secondary image, cover art)' }; if (hit) return { evidence: dctEvidence(hit.top), headline: `${hit.role} at ${hit.offset}: ${hit.top.label}${hit.top.password ? ` (password "${hit.top.password}")` : ''}${hit.top.preview ? `: "${hit.top.preview}"` : ''} - ${hit.top.why}`, artefact: hit.top.data ? { bytes: hit.top.data, name: `embedded_${hit.offset}_payload.bin` } : null }; if (chi) return { evidence: [stat(true, 'chi-square pair test on an embedded JPEG')], headline: `${chi.role} at ${chi.offset}: chi-square pair test ${String(chi.chi.detail || '').slice(0, 70)}` }; return { evidence: [], headline: `${r.length} embedded JPEG${r.length === 1 ? '' : 's'} (${[...new Set(r.map((x) => x.role))].join(', ')}): no scheme produced a payload, no pair signature` }; } },
  { id: 'graphExchange', title: 'Steghide (graph-based sample exchange)', kinds: ['audio', 'image', 'file'], modules: ['stegformats/jpegReport.js'], fns: ['graphExchangeReport'], input: 'bytes', needsPasswords: true,
    applies: (c) => moduleAvailable('stegjpeg/ops.js') && (/^(WAV|BMP)/i.test(c.format || '') || /\.au$/i.test(c.fileName || '')),
    summarize: (r) => (r.found ? { evidence: [ev(E.OWN, 'graph-exchange payload with valid checksum')], headline: `${r.password ? `password "${r.password}": ` : ''}${r.preview ? `"${r.preview}" - ` : ''}${r.why}`, artefact: r.data ? { bytes: r.data, name: r.filename || 'exchange_payload.bin' } : null } : { evidence: [], headline: r.unsupported ? `not supported for this carrier (${r.unsupported})` : `nothing with the empty password${r.tried > 1 ? ` or ${r.tried - 1} list passwords` : ''}` }) },
  // Long recordings: streams the whole file (DTMF sequences, sample-LSB text) instead of the analysed head.
  { id: 'wholeAudio', title: 'Whole-file audio scan', kinds: ['audio'], modules: ['stegformats/audioStream.js'], fns: ['wholeAudioScan'], input: 'bytes', applies: (c) => !!c.coverage,
    summarize: (r) => {
      if (r.error) return { evidence: [], headline: r.error };
      const t = (sec) => `${Math.floor(sec / 60)}:${String(Math.floor(sec % 60)).padStart(2, '0')}`;
      const items = [
        ...r.lsb.map((x) => ({ sec: x.sec, e: ev(E.FLAG, 'sample text'), txt: `sample text at ${t(x.sec)} (${x.stream}, bit ${x.plane}, ${x.order}): "${x.text.slice(0, 50)}"` })),
        ...r.dtmf.map((x) => ({ sec: x.sec, e: ev(E.DECODED, 'DTMF digits with regular timing'), txt: `DTMF ${x.digits} at ${t(x.sec)}` })),
        ...(r.morse || []).map((x) => ({ sec: x.sec, e: ev(E.DECODED, 'Morse decoded to words'), txt: `Morse at ${t(x.sec)}${x.where || ''}: "${x.text.slice(0, 40)}"` })),
        ...(r.fsk || []).map((x) => ({ sec: x.sec, e: ev(E.DECODED, 'modem message with valid framing'), txt: `FSK ${x.mark}/${x.space} Hz ${x.baud} Bd at ${t(x.sec)}${x.where || ''}: "${x.text.slice(0, 40)}"` })),
        ...(r.sstv || []).map((x) => ({ sec: x.sec, e: x.vis != null ? ev(E.DECODED, 'SSTV VIS header with valid parity') : stat(true, 'SSTV line sync'), txt: x.vis != null ? `SSTV VIS ${x.vis} at ${t(x.sec)}` : `SSTV ${x.why} from ${t(x.sec)}` })),
      ].sort((p, q) => (q.e.kind !== E.STATISTIC ? 1 : 0) - (p.e.kind !== E.STATISTIC ? 1 : 0) || p.sec - q.sec);
      const cov = `whole file (${t(r.seconds)}; ${r.coverage || 'first channel, bit 0'})`;
      return items.length
        ? { evidence: items.map((x) => x.e), headline: `${items.slice(0, 4).map((x) => x.txt).join(' | ')} - ${cov}`, openAt: [...new Set(items.map((x) => Math.floor(x.sec)))].sort((p, q) => p - q) }
        : { evidence: [], headline: `${cov}: no sample text, DTMF, Morse, FSK or SSTV` };
    } },
  { id: 'txDecoders', title: 'Text decoders', kinds: ['text'], modules: ['stegformats/pixelReport.js'], fns: ['txDecoders'], input: 'text', applies: () => moduleAvailable('stegpixel/textStego.js'),
    summarize: (r) => (r.length ? { evidence: r.filter((x) => x.verified).map((x) => ev(E.FLAG, `${x.name}: verified text`)), headline: r.some((x) => x.verified) ? r.filter((x) => x.verified).map((x) => `${x.name}: ${x.value.slice(0, 60)}`).join(' | ') : `no decoder produced readable text (${r.length} checked)` } : { evidence: [], headline: 'no decoder found anything' }) },
);

export function applicableLibAnalyzers(ctx, { report = false, lib = false } = {}) {
  return LIB_ANALYZERS.filter((a) => {
    if (!a.kinds.includes(ctx.kind)) return false;
    if (report && a.report === false) return false;
    if (lib && !a.lib) return false;
    if (!a.modules.some(moduleAvailable)) return false;
    try { return !a.applies || a.applies(ctx); } catch (e) { return false; }
  });
}

/** Add or replace a library analyser declaration (for the stegjpeg / stegpixel / stegaudio libraries). */
export function declareLibAnalyzer(def) {
  const i = LIB_ANALYZERS.findIndex((d) => d.id === def.id);
  if (i >= 0) LIB_ANALYZERS[i] = def; else LIB_ANALYZERS.push(def);
}
