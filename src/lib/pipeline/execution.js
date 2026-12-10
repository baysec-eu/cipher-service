// Where recipes run: in the execution worker (default), or inline on the main
// thread for recipes that use main-thread-only operations, and in Node (tests,
// CLI) where there is no Worker. Graph nodes go through the same path
// (index.js applyStep uses the executor installed here).
// The catalogue (index.js) is loaded here only for the inline fallback, so the
// page itself never pulls in the operation implementations.
import { setExecutor } from './runtimeRef.js';
import { createWorkerRunner, needsMainThread } from './workerRunner.js';
import { isBytesValue, isAudioBytes } from './pipeline.js';
import { audioKey } from './audioKey.js';

const runRecipe = async (...a) => (await import('../index.js')).runRecipe(...a);

let runner = null;
function getRunner() {
  if (runner || typeof Worker === 'undefined' || typeof window === 'undefined') return runner;
  try {
    runner = createWorkerRunner(() => new Worker(new URL('./runWorker.js', import.meta.url), { type: 'module' }));
    runner.warm();
  } catch { runner = null; }
  return runner;
}

/** Run a recipe; same result shape as runRecipe. opts: signal, onProgress, onStep, onTick, hardLimitMs, yieldFirst. */
// Only structured-cloneable data crosses to the worker. Variables travel as
// plain data (`opts.variables`), so no step needs the main thread any more; a
// step that still carries a live object is a clear error, never a silent
// main-thread run.
function cloneError(steps, opts) {
  try { structuredClone(steps); structuredClone(opts.variables || null); return null; } catch (e) { return e; }
}

// Audio carrier ops: a compressed audio upload (MP3, OGG, ...) is decoded once
// here (Web Audio lives on the main thread, decoding itself is off-thread) and
// the WAV is handed to the worker; WAV uploads are read in the worker directly.
const AUDIO_OPS = new Set(['steg_audio_embed', 'steg_audio_extract', 'audio_spectrogram', 'audio_lsb_chi']);
let audioMemo = null; // { key, wav }

function usesAudio(steps) {
  for (const s of steps || []) {
    if (s && Array.isArray(s.steps) && usesAudio(s.steps)) return true;
    if (s && AUDIO_OPS.has(s.id)) return true;
  }
  return false;
}

async function preDecodeAudio(input, steps) {
  if (!isBytesValue(input) || !usesAudio(steps) || !isAudioBytes(input.bytes)) return null;
  const b = input.bytes;
  if (b.length > 12 && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57) return null; // WAV
  const key = audioKey(b);
  if (audioMemo && audioMemo.key === key) return audioMemo;
  try {
    const { decodeToWav } = await import('../../components/stegoAudioDecode.js');
    const wav = await decodeToWav(b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));
    const u8 = wav instanceof Uint8Array ? wav : new Uint8Array(wav);
    audioMemo = { key, wav: u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) };
    return audioMemo;
  } catch { return null; }
}

export async function execute(input, steps, opts = {}) {
  const r = getRunner();
  if (r) {
    const ce = cloneError(steps, opts);
    if (ce) return { ok: false, value: '', lastGood: null, notes: [], stats: {}, variables: [], error: { path: [], opId: '', opName: '', message: `a step parameter holds a live object that cannot be sent to the worker - use run variables instead (${ce.message})`, details: '' } };
  }
  if (r && !needsMainThread(steps)) {
    const pre = await preDecodeAudio(input, steps);
    if (pre) opts = { ...opts, preDecodedAudio: pre };
  }
  if (!r || needsMainThread(steps)) {
    const { onStep, onTick, hardLimitMs, ...rest } = opts; // eslint-disable-line no-unused-vars
    return runRecipe(input, steps, { ...rest, onStepStart: onStep ? (s) => onStep({ ...s, at: Date.now(), started: Date.now() }) : undefined });
  }
  return r.run(input, steps, opts);
}

export function inWorker(steps) { return !!getRunner() && !needsMainThread(steps); }

setExecutor(execute);

// Dev server only: a hot update or full reload replaces the code a run was
// started with - end it with a clear message instead of leaving it pending.
if (import.meta.hot) {
  const stop = () => { if (runner) runner.interrupt('run interrupted by a dev reload - run it again'); };
  import.meta.hot.on('vite:beforeFullReload', stop);
  import.meta.hot.dispose(stop);
}
