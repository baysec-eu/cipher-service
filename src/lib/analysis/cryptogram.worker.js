// Persistent Web Worker for the cryptogram workspace. Language packs are
// decoded once and kept; each solve runs the solver generator and yields to
// the event loop between steps, so a 'cancel' message stops it promptly.
// Auto language: texts without Polish letters are solved in English first;
// Polish is added (and the readings merged) only when the English reading is
// not confident. Texts with Polish letters go straight to Polish. Texts without word spaces also load the letter 5-gram
// pack of each language tried.
import '../../polyfills.js';
import { solveCryptogramSteps, parseCipher, cipherStats, decideWords } from './cryptogram.js';
import { loadLanguage, loadNgrams } from './lang/packs.js';

let current = 0;           // id of the solve that may run
const cancelled = new Set();
const tick = () => new Promise(r => setTimeout(r, 0));

async function run(id, text, opts, scale = 1, base = 0) {
  const it = solveCryptogramSteps(text, opts);
  let r = it.next();
  while (!r.done) {
    const d = r.value;
    self.postMessage({ id, type: 'progress', data: { ...d, progress: base + scale * (d.progress || 0) } });
    await tick();
    if (cancelled.has(id) || id !== current) throw new Error('cancelled');
    r = it.next();
  }
  return r.value;
}

async function load(id, langs, ngrams) {
  const models = {};
  for (const l of langs) {
    self.postMessage({ id, type: 'progress', data: { phase: `loading ${l === 'en' ? 'English' : 'Polish'} pack`, progress: 0, candidates: [] } });
    try { models[l] = await loadLanguage(l); } catch (e) { if (l !== 'en') throw e; }
    if (ngrams) { try { ngrams[l] = await loadNgrams(l); } catch (e) { /* the older engine answers */ } }
  }
  return models;
}

const convincing = (r) => r && r.best && r.confidence === 'high' && (!r.quality || r.quality.coverage >= 0.95);

self.onmessage = async (e) => {
  const msg = e.data || {};
  if (msg.type === 'cancel') { cancelled.add(msg.id); return; }
  if (msg.type === 'stats') {
    try { self.postMessage({ id: msg.id, type: 'stats', data: cipherStats(parseCipher(msg.text, msg.options || {})) }); }
    catch (err) { self.postMessage({ id: msg.id, type: 'stats', data: null }); }
    return;
  }
  const { id, text, options } = msg;
  current = id;
  try {
    const opts = { ...(options || {}), deadline: String(text || '').length > 1500 ? Date.now() + 28000 : 0 };
    const lang = opts.language || 'en';
    const parsed0 = parseCipher(text, opts);
    const ngrams = decideWords(parsed0, opts.spaces || 'auto') ? null : {};
    if (ngrams) opts.ngrams = ngrams;
    let result;
    if (lang === 'en') result = await run(id, text, { ...opts, models: await load(id, ['en'], ngrams) });
    else if (lang === 'pl' || lang === 'pl-ascii') result = await run(id, text, { ...opts, models: await load(id, [lang], ngrams) });
    else {
      const parsed = parsed0;
      const polishLetters = /[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]/.test(text);
      const en = await load(id, ['en'], ngrams);
      let first = null;
      // English first (texts without Polish letters); Polish only when the
      // English reading is not confident
      if (!polishLetters) {
        first = await run(id, text, { ...opts, language: 'en', models: en }, 0.4, 0);
        // with word boundaries Polish is always tried unless English settles it
        const special = first && first.classification && (/homophonic|data|unsupported/.test(first.classification.kind) || (/polyalphabetic|transposition/.test(first.classification.kind) && !decideWords(parsed, opts.spaces || 'auto')));
        // with clues both languages always run as well (a clue must never
        // drop the other language's readings)
        const c = opts.clues || {};
        const hasClues = Object.keys(c.fixed || {}).length || Object.keys(c.exclude || {}).length || (c.cribs || []).length;
        if ((convincing(first) && !hasClues) || special) {
          first.languageScores = [{ language: 'en', score: Number((first.languageScore || 0).toFixed(3)) }];
          result = first;
        }
      }
      if (!result) {
        const pl = await load(id, polishLetters ? ['pl'] : (ngrams ? ['pl-ascii'] : ['pl', 'pl-ascii']), ngrams);
        result = await run(id, text, { ...opts, language: 'auto', models: { ...en, ...pl }, precomputed: first ? { en: first } : undefined }, first ? 0.6 : 1, first ? 0.4 : 0);
      }
    }
    if (id === current && !cancelled.has(id)) self.postMessage({ id, type: 'done', data: result });
  } catch (err) {
    const m = err && err.message ? err.message : String(err);
    if (m === 'cancelled') self.postMessage({ id, type: 'cancelled' });
    else self.postMessage({ id, type: 'error', message: m });
  } finally {
    cancelled.delete(id);
  }
};
