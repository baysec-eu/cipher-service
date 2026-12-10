import React, { useState, useCallback, useMemo, useRef, useEffect } from 'react';
import {
  Play, Square, Undo2, Redo2, RotateCcw, Lock, Unlock, Copy, Check, Shuffle, ArrowDownToLine,
  ClipboardPaste, SlidersHorizontal, Wrench,
} from 'lucide-react';
import {
  parseCipher, cipherStats, classifyCipher, applyMapping, patternHelper, encryptCryptogram,
  randomAlphabet, parseClues, solveCryptogramSteps, PLAIN_ALPHABETS,
} from '../lib/analysis/cryptogram.js';
import { ENGLISH_FREQ } from '../lib/analysis/cryptanalysis.js';
import { LANG_CREDIT, LANG_SOURCES } from '../lib/analysis/lang/packs.js';
import { identifyBanner } from '../lib/analysis/identify/classical.js';
import { nextLabel } from '../lib/analysis/identify/next.js';
import { sendTo } from '../lib/shared/sendTo.js';
import { CopySaveSend, useViewShortcuts } from './shared/index.js';

const NOT_SIMPLE = new Set(['transposition', 'polyalphabetic', 'digraphic', 'fractionating']);
import './SubstitutionSolver.css';

import { SUBSTITUTION_EXAMPLES as EXAMPLES } from '../lib/analysis/substitutionExamples.js';

const SPACE_OPTS = [['auto', 'Auto'], ['trust', 'Trust spaces'], ['ignore', 'Ignore spaces']];
const SYMBOL_OPTS = [['auto', 'Auto'], ['chars', 'Characters'], ['tokens', 'Tokens (12 5 19)']];
const CASE_OPTS = [['auto', 'Auto'], ['fold', 'A = a'], ['keep', 'A != a']];
const PUNCT_OPTS = [['auto', 'Auto'], ['pass', 'Pass through'], ['symbols', 'Cipher symbols']];
const DIGIT_OPTS = [['auto', 'Auto'], ['pass', 'Pass through'], ['symbols', 'Cipher symbols']];
const LANG_TAG = { en: 'EN', pl: 'PL', 'pl-ascii': 'PL a-z' };
const VIEW_CAP = 4000; // symbols rendered in the aligned view before "Show all"
const LANG_OPTS = [['auto', 'Auto (English / Polish)'], ['en', 'English'], ['pl', 'Polish'], ['pl-ascii', 'Polish without diacritics']];
const LANG_NAMES = { en: 'English', pl: 'Polish', 'pl-ascii': 'Polish without diacritics' };
const ENGLISH_SORTED = [...ENGLISH_FREQ].sort((a, b) => b - a);

// ---------------------------------------------------------------------------
// Pair list syntax: "A=2, C=B; 7=E" or one per line. Any symbol (single
// character, or a token such as 12) maps to any text; empty value clears.
// ---------------------------------------------------------------------------
function parsePairs(str) {
  const pairs = [];
  const bad = [];
  for (const raw of String(str || '').split(/[,;\n]+|\s+(?=\S+\s*=)/)) {
    const t = raw.trim();
    if (!t) continue;
    const m = t.match(/^(=)\s*=\s*(.*)$/s) || t.match(/^(.+?)\s*=\s*(.*)$/s);
    if (m && /\S/.test(m[1])) pairs.push([m[1].trim() || m[1], m[2].trim().toLocaleUpperCase()]);
    else bad.push(t);
  }
  return { pairs, bad };
}
function pairsToText(mapping, symbols) {
  return symbols.filter(s => mapping[s]).map(s => `${s}=${mapping[s]}`).join(', ');
}

// The restored text is computed from the best candidate; when the user edits
// the mapping afterwards it no longer matches, so fall back to the live text.
// Letters of symbols marked uncertain (e.g. seen only once) are underlined in
// the plaintext line.
function markUncertain(text, parsed, uncertain) {
  if (!uncertain || !uncertain.size || parsed.tokenMode) return text;
  const chars = Array.from(text);
  const once = new Set(parsed.symbols.filter(x => x.count === 1).map(x => x.sym));
  const out = [];
  let i = 0, buf = '';
  for (const u of parsed.units) {
    if (u.t === 'sym') {
      const ch = chars[i++] ?? '';
      if (uncertain.has(u.s)) { if (buf) { out.push(buf); buf = ''; } out.push(<u key={i} className="cg-unc" title={once.has(u.s) ? 'Symbol occurs once - letter not determined by statistics' : 'Uncertain letter'}>{ch}</u>); }
      else buf += ch;
    } else { const n = Array.from(u.s).length; buf += chars.slice(i, i + n).join(''); i += n; }
  }
  if (i < chars.length) buf += chars.slice(i).join('');
  if (buf) out.push(buf);
  return out;
}

function applyRestoredCase(restored, live) {
  const fold = (t) => t.normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[łŁ]/g, (c) => (c === 'ł' ? 'l' : 'L'));
  return fold(restored) === fold(live) ? restored : live;
}

// First `cap` symbols of the aligned view (large texts render quickly).
function capItems(items, cap) {
  let n = 0;
  const out = [];
  for (const it of items) {
    if (it.type === 'word') { n += it.syms.length; if (n > cap) break; }
    out.push(it);
  }
  return out;
}

function useCopy() {
  const [copied, setCopied] = useState('');
  const copy = useCallback((label, text) => {
    try { navigator.clipboard.writeText(text); } catch (_) { /* ignore */ }
    setCopied(label);
    setTimeout(() => setCopied(c => (c === label ? '' : c)), 1200);
  }, []);
  return [copied, copy];
}

function SubstitutionSolver({ incoming = null } = {}) {
  // Send to / Identify hand-over (shell): load incoming.text as the cryptogram, same path as the textarea's onChange
  useEffect(() => {
    if (!incoming || typeof incoming.text !== 'string') return;
    if (solving) stopSolve();
    setResult(null); setCandidates([]); setActiveCand(-1); setPuzzle(incoming.text); setPlainOverride(null); setPairMsg("");
  }, [incoming && incoming.at]); // eslint-disable-line react-hooks/exhaustive-deps
  const [tab, setTab] = useState('solve');           // solve | encrypt
  const [puzzle, setPuzzle] = useState('');
  const [spaces, setSpaces] = useState('auto');
  const [symbolMode, setSymbolMode] = useState('auto');
  const [caseMode, setCaseMode] = useState('auto');
  const [punctMode, setPunctMode] = useState('auto');
  const [digitMode, setDigitMode] = useState('auto');
  const [showAll, setShowAll] = useState(false);
  const [wordIs, setWordIs] = useState('');
  const [wordIsMsg, setWordIsMsg] = useState('');
  const [language, setLanguage] = useState('auto');
  const [restoreDia, setRestoreDia] = useState(true);
  const [plModels, setPlModels] = useState(null);
  const [packInfo, setPackInfo] = useState(null);
  const [cluesText, setCluesText] = useState('');
  const [mapping, setMapping] = useState({});
  const [locks, setLocks] = useState(() => new Set());
  const [history, setHistory] = useState({ past: [], future: [] });
  const [solving, setSolving] = useState(false);
  const [progress, setProgress] = useState(0);
  const [phase, setPhase] = useState('');
  const [result, setResult] = useState(null);
  const [candidates, setCandidates] = useState([]);
  const [activeCand, setActiveCand] = useState(-1);
  const [plainOverride, setPlainOverride] = useState(null); // for non-substitution candidates
  const [hoverSym, setHoverSym] = useState(null);
  const [selSym, setSelSym] = useState(null);
  const [selWord, setSelWord] = useState(-1);
  const [sideTab, setSideTab] = useState('mapping');
  const [pairInput, setPairInput] = useState('');
  const [pairMsg, setPairMsg] = useState('');
  const [sortBy, setSortBy] = useState('freq');
  const [strictPattern, setStrictPattern] = useState(true);
  const [wordBreaks, setWordBreaks] = useState(true);
  // phone layout (<= 760 px, mobile-data.css): Options and Tools sheets, collapsed ciphertext.
  // The phone-only elements are display: none on wider screens, so desktop is unchanged.
  const [mOpts, setMOpts] = useState(false);
  const [mTools, setMTools] = useState(false);
  const [mEdit, setMEdit] = useState(false);
  const [copied, copy] = useCopy();
  const workerRef = useRef(null);
  const puzzleRef = useRef('');
  const runIdRef = useRef(0);
  const cellRefs = useRef({});

  puzzleRef.current = puzzle;
  const parseOpts = useMemo(() => ({
    symbolMode,
    caseSensitive: caseMode === 'auto' ? 'auto' : caseMode === 'keep',
    ignorePunct: punctMode === 'auto' ? 'auto' : punctMode === 'pass',
    digits: digitMode,
  }), [symbolMode, caseMode, punctMode, digitMode]);
  const parsed = useMemo(() => parseCipher(puzzle, parseOpts), [puzzle, parseOpts]);
  const symbols = useMemo(() => parsed.symbols.map(s => s.sym), [parsed]);
  const countOf = useMemo(() => Object.fromEntries(parsed.symbols.map(s => [s.sym, s.count])), [parsed]);
  // Statistics are computed only while the Statistics tab is open; the type
  // banner looks at the first few thousand characters (large pastes stay fast).
  const stats = useMemo(() => (sideTab === 'stats' && parsed.length ? cipherStats(parsed) : null), [parsed, sideTab]);
  // Cipher-type banner from the Identify engine, computed after render so it
  // never delays typing or Auto-solve (the solver keeps its own decisions).
  const [classification, setClassification] = useState(null);
  useEffect(() => {
    if (parsed.length < 8) { setClassification(null); return undefined; }
    const t = setTimeout(() => {
      let c = null;
      try { c = identifyBanner(puzzle); } catch { c = null; }
      // the engine reads letters only: number and symbol ciphers get the
      // symbol-level classifier instead of "too short"
      if ((!c || c.kind === 'tooshort') && parsed.length >= 20 && parsed.length <= 5000) c = classifyCipher(parsed);
      setClassification(c);
    }, 0);
    return () => clearTimeout(t);
  }, [parsed, puzzle]);
  // A confident solve (full-dictionary reading 1) is a verified fact and
  // overrides the statistical verdict; otherwise the engine's verdict shows.
  const solvedHead = result && result.candidates && result.candidates[0];
  const solvedType = result && !result.error && !result.refused && result.classification
    && ((result.confidence === 'high' && !result.ambiguous) || (solvedHead && solvedHead.allWords === true)) ? result.classification : null;
  const banner = solvedType || classification;
  const bannerNext = !solvedType && banner && NOT_SIMPLE.has(banner.kind) && banner.identify && banner.identify.hypotheses
    ? (banner.identify.hypotheses[0].next || [])[0] || null : null;

  // Words with unit indices, for the aligned view and the pattern helper.
  const layout = useMemo(() => {
    const items = [];
    const words = [];
    let cur = null;
    parsed.units.forEach((u, i) => {
      if (u.t === 'sym') {
        if (!cur) { cur = { type: 'word', syms: [], index: words.length }; items.push(cur); words.push(cur); }
        cur.syms.push({ s: u.s, i });
      } else {
        if (u.word || u.punct) cur = null;
        if (u.gap) return; // token separators are not displayed
        items.push({ type: 'sep', s: u.s, i });
      }
    });
    return { items, words };
  }, [parsed]);

  // ---- mapping state with undo/redo ----
  const snapshot = useCallback(() => ({ mapping, locks: new Set(locks) }), [mapping, locks]);
  const commit = useCallback((nextMapping, nextLocks) => {
    setHistory(h => ({ past: [...h.past.slice(-199), snapshot()], future: [] }));
    setMapping(nextMapping);
    if (nextLocks) setLocks(nextLocks);
    setPlainOverride(null);
  }, [snapshot]);
  const undo = () => setHistory(h => {
    if (!h.past.length) return h;
    const prev = h.past[h.past.length - 1];
    const cur = snapshot();
    setMapping(prev.mapping); setLocks(prev.locks);
    return { past: h.past.slice(0, -1), future: [cur, ...h.future] };
  });
  const redo = () => setHistory(h => {
    if (!h.future.length) return h;
    const next = h.future[0];
    const cur = snapshot();
    setMapping(next.mapping); setLocks(next.locks);
    return { past: [...h.past, cur], future: h.future.slice(1) };
  });
  const setCell = (sym, value) => {
    const next = { ...mapping };
    if (value === '') delete next[sym]; else next[sym] = value.toLocaleUpperCase();
    commit(next);
  };
  const toggleLock = (sym) => {
    const nl = new Set(locks);
    if (nl.has(sym)) nl.delete(sym); else nl.add(sym);
    commit(mapping, nl);
  };
  const lockAllSolved = () => commit(mapping, new Set(symbols.filter(s => mapping[s])));
  const unlockAll = () => commit(mapping, new Set());
  const resetMapping = () => commit({}, new Set());

  const normSym = useCallback((s) => {
    if (parsed.caseSensitive) return s;
    return s.length === 1 && /[a-z]/i.test(s) ? s.toUpperCase() : (parsed.tokenMode ? s.toUpperCase() : s);
  }, [parsed]);
  // Clue check at the field: a clue that cannot apply anywhere is reported
  // with the reason instead of silently changing nothing.
  const clueErrors = useMemo(() => {
    if (!cluesText.trim() || !parsed.length) return [];
    const errs = [];
    const { fixed, exclude, cribs } = parseClues(cluesText);
    const present = new Set(symbols);
    const fixedN = {};
    const byLetter = {};
    for (const [k, v] of Object.entries(fixed)) {
      const sym = normSym(k);
      const letter = String(v).toUpperCase();
      if (!present.has(sym)) { errs.push(`${k}=${v}: ${k} does not occur in the ciphertext`); continue; }
      if (Array.from(letter).length !== 1 || !/\p{L}/u.test(letter)) { errs.push(`${k}=${v}: give one letter`); continue; }
      if (fixedN[sym] && fixedN[sym] !== letter) errs.push(`${k}: set to both ${fixedN[sym]} and ${letter}`);
      if (byLetter[letter] && byLetter[letter] !== sym) errs.push(`${byLetter[letter]} and ${k} cannot both be ${letter}`);
      fixedN[sym] = letter; byLetter[letter] = sym;
    }
    for (const k of Object.keys(exclude)) if (!present.has(normSym(k))) errs.push(`${k}!=${exclude[k]}: ${k} does not occur in the ciphertext`);
    const pattern = (arr) => { const m = new Map(); return arr.map(x => { if (!m.has(x)) m.set(x, m.size); return m.get(x); }).join('.'); };
    const fitsAt = (syms, crib) => {
      if (syms.length !== crib.length || pattern(syms) !== pattern(crib)) return false;
      return syms.every((sy, i) => (!fixedN[sy] || fixedN[sy] === crib[i]) && (!byLetter[crib[i]] || byLetter[crib[i]] === sy));
    };
    const all = parsed.units.filter(u => u.t === 'sym').map(u => normSym(u.s));
    const words = layout.words.map(w => w.syms.map(x => normSym(x.s)));
    const lens = words.slice(0, -1).map(w => w.length);
    const grouped = lens.length >= 2 && lens.every(l => l === lens[0]) && lens[0] >= 4;
    const useWords = spaces !== 'ignore' && words.length > 1 && !grouped;
    for (const raw of cribs) {
      const crib = Array.from(String(raw).toUpperCase()).filter(ch => /\p{L}/u.test(ch));
      if (crib.length < 2) continue;
      if (crib.length > all.length) { errs.push(`crib ${raw}: longer than the ciphertext (${crib.length} letters, ${all.length} symbols)`); continue; }
      let win = false;
      for (let i = 0; !win && i + crib.length <= all.length; i++) win = fitsAt(all.slice(i, i + crib.length), crib);
      if (!win) { errs.push(`crib ${raw}: its letter pattern ${pattern(crib).split('.').map(n => String.fromCharCode(65 + Number(n))).join('')} fits nowhere in the ciphertext${Object.keys(fixedN).length ? ' (with the other clues)' : ''}`); continue; }
      if (useWords && !words.some(w => fitsAt(w, crib))) {
        const sameLen = words.filter(w => w.length === crib.length).length;
        errs.push(`crib ${raw}: ${sameLen ? `no ${crib.length}-letter word has its letter pattern` : `no word has ${crib.length} letters`} (set Word spaces to Ignore spaces to place it across words)`);
      }
    }
    return errs;
  }, [cluesText, parsed, symbols, normSym, layout, spaces]);

  // Applies the readable pairs and reports what could not be used, so the
  // caller can keep the text and show it instead of silently dropping it.
  const applyPairs = (text, replace) => {
    const { pairs, bad } = parsePairs(text);
    const unknown = [];
    const next = replace ? {} : { ...mapping };
    let applied = 0;
    for (const [s, v] of pairs) {
      const k = normSym(s);
      if (!countOf[k]) { unknown.push(s); continue; }
      if (v === '') delete next[k]; else next[k] = v;
      applied++;
    }
    if (applied) commit(next);
    return { applied, bad, unknown };
  };
  const pairFeedback = (r) => {
    const parts = [];
    if (r.bad.length) parts.push(`Not a pair (use A=B): ${r.bad.join(', ')}`);
    if (r.unknown.length) parts.push(`Not in the ciphertext: ${r.unknown.join(', ')}`);
    return parts.join('. ');
  };
  const submitPairs = () => {
    const r = applyPairs(pairInput, false);
    const msg = pairFeedback(r);
    setPairMsg(msg);
    if (!msg) setPairInput('');
  };

  // Conflicts: one plaintext letter used by several cipher symbols.
  const conflicts = useMemo(() => {
    const by = new Map();
    for (const s of symbols) {
      const v = (mapping[s] || '').toUpperCase();
      if (!v) continue;
      if (!by.has(v)) by.set(v, []);
      by.get(v).push(s);
    }
    const out = new Set();
    for (const list of by.values()) if (list.length > 1) list.forEach(s => out.add(s));
    return out;
  }, [mapping, symbols]);
  const uncertain = useMemo(() => new Set((result && result.uncertain) || []), [result]);
  const solvedCount = symbols.filter(s => mapping[s]).length;
  const plaintext = useMemo(() => (plainOverride != null ? plainOverride : applyMapping(parsed, mapping, '_')), [parsed, mapping, plainOverride]);

  // ---- solver: one persistent Web Worker (language packs stay decoded),
  // every solve tagged with an id; results of any other id are ignored. ----
  const handlersRef = useRef({});
  const idleTimerRef = useRef(null);
  const getWorker = useCallback(() => {
    if (workerRef.current) return workerRef.current;
    let worker = null;
    try { worker = new Worker(new URL('../lib/analysis/cryptogram.worker.js', import.meta.url), { type: 'module' }); } catch (_) { worker = null; }
    if (!worker) return null;
    worker.onmessage = (e) => {
      const m = e.data || {};
      const h = handlersRef.current[m.id];
      if (!h) return;
      if (m.type === 'progress') h.progress(m.data);
      else if (m.type === 'done') { delete handlersRef.current[m.id]; h.done(m.data); }
      else if (m.type === 'error') { delete handlersRef.current[m.id]; h.error(m.message); }
      else if (m.type === 'cancelled') { delete handlersRef.current[m.id]; if (h.cancelled) h.cancelled(); }
    };
    worker.onerror = (e) => { for (const h of Object.values(handlersRef.current)) h.error(e.message || 'Worker failed'); handlersRef.current = {}; workerRef.current = null; };
    workerRef.current = worker;
    return worker;
  }, []);
  const scheduleIdle = useCallback(() => {
    clearTimeout(idleTimerRef.current);
    // free the decoded packs after 5 idle minutes
    idleTimerRef.current = setTimeout(() => { if (workerRef.current && !Object.keys(handlersRef.current).length) { workerRef.current.terminate(); workerRef.current = null; } }, 5 * 60 * 1000);
  }, []);
  const stopSolve = useCallback(() => {
    const id = runIdRef.current;
    runIdRef.current++;
    const w = workerRef.current;
    if (w && handlersRef.current[id]) {
      // cooperative cancel; hard terminate if the worker does not answer quickly
      const h = handlersRef.current[id];
      let acked = false;
      h.cancelled = () => { acked = true; };
      h.progress = () => {}; h.done = () => {}; h.error = () => {};
      w.postMessage({ type: 'cancel', id });
      setTimeout(() => { if (!acked && workerRef.current === w) { w.terminate(); workerRef.current = null; handlersRef.current = {}; } }, 400);
    }
    setSolving(false);
    setPhase('stopped');
  }, []);
  useEffect(() => () => { clearTimeout(idleTimerRef.current); if (workerRef.current) workerRef.current.terminate(); }, []);

  const applyCandidate = useCallback((cand, idx, baseMapping, baseLocks) => {
    setActiveCand(idx);
    if (!cand) return;
    if (!cand.mapping) { setPlainOverride(cand.plaintext); return; }
    setPlainOverride(null);
    const next = {};
    for (const s of Object.keys(cand.mapping)) next[s] = cand.mapping[s];
    for (const s of baseLocks) if (baseMapping[s] !== undefined) next[s] = baseMapping[s];
    setMapping(next);
  }, []);

  const runSolve = useCallback(() => {
    if (!parsed.length) return;
    stopSolve();
    const id = ++runIdRef.current;
    const clues = parseClues(cluesText);
    const fixed = { ...clues.fixed };
    for (const s of locks) if (mapping[s] && /^\p{L}$/u.test(mapping[s])) fixed[s] = mapping[s].toUpperCase();
    const normFixed = {};
    for (const [k, v] of Object.entries(fixed)) normFixed[normSym(k)] = v;
    const normExcl = {};
    for (const [k, v] of Object.entries(clues.exclude)) normExcl[normSym(k)] = v;
    const options = { ...parseOpts, spaces, language, clues: { fixed: normFixed, exclude: normExcl, cribs: clues.cribs }, maxCandidates: 12 };
    const baseMapping = mapping;
    const baseLocks = new Set(locks);
    const textAtStart = puzzle;
    setHistory(h => ({ past: [...h.past.slice(-199), { mapping, locks: new Set(locks) }], future: [] }));
    setSolving(true); setProgress(0); setPhase('starting'); setResult(null); setCandidates([]); setActiveCand(-1);

    // progress updates are throttled to keep the page responsive
    let lastUi = 0;
    const valid = () => id === runIdRef.current && puzzleRef.current === textAtStart;
    const onProgress = (data) => {
      if (!valid()) return;
      const now = Date.now();
      if (now - lastUi < 250) return;
      lastUi = now;
      setProgress(data.progress || 0);
      setPhase(data.phase || '');
      if (data.candidates && data.candidates.length) {
        setCandidates(data.candidates);
        applyCandidate(data.candidates[0], 0, baseMapping, baseLocks);
      }
    };
    const onDone = (data) => {
      if (!valid()) return;
      setSolving(false); setProgress(1); setPhase('done');
      // A solve that produces nothing says so.
      if (!data || ((!data.candidates || !data.candidates.length) && !data.error)) data = { ...(data || {}), candidates: [], error: 'No solution was found for this text. Check the Symbols, Digits and Word spaces options, or add a clue.' };
      setResult(data);
      setCandidates(data.candidates || []);
      if (data.candidates && data.candidates.length) applyCandidate(data.candidates[0], 0, baseMapping, baseLocks);
      scheduleIdle();
    };
    const onError = (msg) => {
      if (!valid()) return;
      setSolving(false); setPhase('error'); setResult({ error: msg, candidates: [] });
      scheduleIdle();
    };

    const worker = getWorker();
    if (worker) {
      clearTimeout(idleTimerRef.current);
      handlersRef.current[id] = { progress: onProgress, done: onDone, error: onError };
      worker.postMessage({ id, text: puzzle, options });
    } else {
      // Fallback: run the generator in small slices on the main thread.
      let it = null;
      const tick = async () => {
        if (!it) {
          const { loadLanguage, loadNgrams } = await import('../lib/analysis/lang/packs.js');
          const { decideWords } = await import('../lib/analysis/cryptogram.js');
          const want = language === 'auto' ? ['en', 'pl', 'pl-ascii'] : [language];
          const nospace = !decideWords(parseCipher(puzzle, options), spaces);
          options.models = {};
          if (nospace) options.ngrams = {};
          for (const l of want) {
            options.models[l] = await loadLanguage(l);
            if (nospace) { try { options.ngrams[l] = await loadNgrams(l); } catch (_) { /* older engine */ } }
          }
          it = solveCryptogramSteps(puzzle, options);
        }
        if (!valid()) return;
        try {
          const r = it.next();
          if (r.done) onDone(r.value); else { onProgress(r.value); setTimeout(tick, 0); }
        } catch (err) { onError(err.message); }
      };
      setTimeout(tick, 0);
    }
  }, [parsed, puzzle, cluesText, locks, mapping, parseOpts, spaces, language, stopSolve, applyCandidate, normSym, getWorker, scheduleIdle]);

  // ---- interactions ----
  const focusCell = (sym) => {
    setSelSym(sym);
    setSideTab('mapping');
    setTimeout(() => {
      const el = cellRefs.current[sym];
      if (el) { el.focus(); el.select && el.select(); el.scrollIntoView({ block: 'nearest' }); }
    }, 0);
  };
  const onSymClick = (sym, wordIndex) => {
    setSelWord(wordIndex);
    focusCell(sym);
  };

  const selectedWord = selWord >= 0 && layout.words[selWord] ? layout.words[selWord].syms.map(x => x.s) : null;
  // Language of the dictionary used by the pattern helper: the selected
  // language, or the one auto-detected by the last solve.
  const activeLang = language !== 'auto' ? language : (result && result.language) || 'en';
  useEffect(() => {
    if (activeLang === 'en' || (plModels && plModels[activeLang]) || sideTab !== 'pattern') return;
    let alive = true;
    import('../lib/analysis/lang/packs.js').then(m => m.loadLanguage(activeLang)).then(md => { if (alive) setPlModels(prev => ({ ...(prev || {}), [activeLang]: md })); }).catch(() => {});
    return () => { alive = false; };
  }, [activeLang, plModels, sideTab]);
  const patternResult = useMemo(() => {
    if (!selectedWord) return null;
    let model = null;
    if (activeLang === 'pl' || activeLang === 'pl-ascii') {
      if (!plModels || !plModels[activeLang]) return { matches: [], total: 0, loading: true };
      model = plModels[activeLang];
    }
    try { return patternHelper(selectedWord, mapping, { strict: strictPattern, limit: 400, model }); } catch (_) { return null; }
  }, [selectedWord && selectedWord.join('\u0001'), mapping, strictPattern, activeLang, plModels]); // eslint-disable-line react-hooks/exhaustive-deps
  // "This word is ...": pattern-checked, then its letters become locked cells
  // (hard constraints for the next solve).
  const applyWordIs = () => {
    if (!selectedWord) return;
    const w = Array.from(wordIs.trim().toLocaleUpperCase()).filter(ch => /\p{L}/u.test(ch));
    if (w.length !== selectedWord.length) { setWordIsMsg(`Needs ${selectedWord.length} letters, got ${w.length}.`); return; }
    const symToCh = new Map(), chToSym = new Map();
    for (let i = 0; i < w.length; i++) {
      const sy = selectedWord[i], ch = w[i];
      if (symToCh.has(sy) && symToCh.get(sy) !== ch) { setWordIsMsg(`Does not fit the pattern: symbol ${sy} would be both ${symToCh.get(sy)} and ${ch}.`); return; }
      if (chToSym.has(ch) && chToSym.get(ch) !== sy) { setWordIsMsg(`Does not fit the pattern: ${ch} would stand for two different symbols.`); return; }
      symToCh.set(sy, ch); chToSym.set(ch, sy);
    }
    for (const [sy, ch] of symToCh) {
      for (const other of locks) if (other !== sy && (mapping[other] || '').toUpperCase() === ch) { setWordIsMsg(`Contradicts the locked cell ${other}=${ch}.`); return; }
      if (locks.has(sy) && (mapping[sy] || '').toUpperCase() !== ch) { setWordIsMsg(`Contradicts the locked cell ${sy}=${mapping[sy]}.`); return; }
    }
    const next = { ...mapping };
    const nl = new Set(locks);
    for (const [sy, ch] of symToCh) { next[sy] = ch; nl.add(sy); }
    commit(next, nl);
    setWordIs(''); setWordIsMsg('');
  };
  const applyWord = (word) => {
    if (!selectedWord) return;
    const next = { ...mapping };
    selectedWord.forEach((s, i) => { if (!locks.has(s)) next[s] = word[i]; });
    commit(next);
  };

  const loadExample = (id) => {
    const ex = EXAMPLES.find(e => e.id === id);
    if (!ex) return;
    stopSolve();
    setPuzzle(ex.text);
    setPunctMode(ex.opts && ex.opts.punct ? ex.opts.punct : 'auto');
    setSymbolMode('auto'); setCaseMode('auto'); setSpaces('auto');
    if (ex.id.startsWith('pl')) setLanguage('auto');
    setMapping({}); setLocks(new Set()); setHistory({ past: [], future: [] });
    setResult(null); setCandidates([]); setPlainOverride(null); setSelWord(-1); setSelSym(null);
    setTab('solve');
  };

  // Alternatives rows: readings that differ from an earlier one only in the
  // letters of symbols that occur once are folded into that row. One differing
  // symbol: shown as [A|B|C] in place; several: every complete variant is
  // listed in the row (no bracket groups that suggest other combinations).
  const altRows = useMemo(() => {
    const rows = [];
    const foldKey = (t) => String(t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[łŁ]/g, 'L').toUpperCase();
    const seenText = new Set();
    candidates.forEach((c, i) => {
      // the same text with and without diacritics is one reading
      const fk = foldKey(c.plaintext);
      if (seenText.has(fk)) return;
      seenText.add(fk);
      for (const r of rows) {
        if (r.c.language !== c.language || !r.c.mapping || !c.mapping) continue;
        const diff = Object.keys(c.mapping).filter(sym => c.mapping[sym] !== r.c.mapping[sym]);
        if (diff.length && diff.every(sym => countOf[sym] === 1)) {
          // a variant is offered only when all its words are dictionary words
          // and it scores close to the row's reading
          const close = !Number.isFinite(c.cross) || !Number.isFinite(r.c.cross) || r.c.cross - c.cross <= 0.03;
          // at most three variants per row, best first (candidates are ranked)
          if (c.allWords !== false && close && r.variants.length < 3) r.variants.push({ c, i, diff });
          return;
        }
      }
      rows.push({ c, i, variants: [] });
    });
    for (const r of rows) {
      const base = Array.from(r.c.plaintext || '');
      const slots = new Set(r.variants.flatMap(v => v.diff));
      r.single = r.variants.length > 0 && slots.size === 1;
      if (r.single) {
        const alts = {};
        for (const v of r.variants) {
          const pt = Array.from(v.c.plaintext || '');
          pt.forEach((ch, k) => { if (ch !== base[k]) { alts[k] = alts[k] || new Set([base[k]]); alts[k].add(ch); } });
        }
        r.alts = alts;
        r.text = base.map((ch, k) => (alts[k] ? `[${[...alts[k]].join('|')}]` : ch)).join('');
      } else r.text = r.c.plaintext;
    }
    return rows.slice(0, 50);
  }, [candidates, countOf]);

  const sortedSymbols = useMemo(() => {
    const list = [...symbols];
    if (sortBy === 'alpha') list.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    else if (sortBy === 'plain') list.sort((a, b) => ((mapping[a] || '~') < (mapping[b] || '~') ? -1 : 1));
    return list;
  }, [symbols, sortBy, mapping]);

  // ---- exports ----
  const singleCharPairs = symbols.filter(s => mapping[s] && Array.from(s).length === 1 && Array.from(mapping[s]).length === 1);
  const fromList = singleCharPairs.join('');
  const toList = singleCharPairs.map(s => mapping[s]).join('');
  const recipeJson = JSON.stringify([{ id: 'char_substitute', name: 'Character Substitution (map)', type: 'cipher', params: { from: fromList, to: toList } }], null, 2);
  const keyTable = symbols.map(s => `${s}\t${mapping[s] || ''}\t${countOf[s]}`).join('\n');
  const segmented = result && result.segmented && activeCand === 0 ? result.segmented : null;
  const shownPlain = result && result.restored && restoreDia && plainOverride == null && activeCand === 0 ? applyRestoredCase(result.restored, plaintext) : plaintext;
  const hasSegmented = altRows.some(r => r.c.segmented);
  // Alternatives row text: letters that differ from reading 1 are marked
  // (compared letter by letter, so word breaks do not shift the comparison).
  const topLetters = altRows.length ? Array.from(altRows[0].c.plaintext || '').filter(ch => /\p{L}/u.test(ch)).map(ch => ch.toUpperCase()) : [];
  const rowText = (c, alts, isTop) => {
    const useSeg = wordBreaks && c.segmented && !alts;
    const chars = Array.from((useSeg ? c.segmented : c.plaintext) || '');
    const out = [];
    let k = 0, run = '', runDiff = false;
    const flush = () => { if (run) out.push(runDiff ? <mark key={out.length} className="cg-diff">{run}</mark> : run); run = ''; };
    chars.forEach((ch, pos) => {
      if (alts && alts[pos]) { flush(); out.push(<span key={out.length} className="cg-cand-alt">[{[...alts[pos]].join('|')}]</span>); if (/\p{L}/u.test(ch)) k++; return; }
      const isL = /\p{L}/u.test(ch);
      const d = !isTop && isL && topLetters[k] !== undefined && ch.toUpperCase() !== topLetters[k];
      if (isL) k++;
      if (d !== runDiff) { flush(); runDiff = d; }
      run += ch;
    });
    flush();
    return out;
  };
  const setCipherText = (v) => { if (solving) stopSolve(); setResult(null); setCandidates([]); setActiveCand(-1); setPuzzle(v); setPlainOverride(null); setPairMsg(""); };
  const pasteMobile = async () => { try { const t = await navigator.clipboard.readText(); if (t) setCipherText(t); } catch { /* clipboard not available: the box still takes a paste */ } };
  const mSolved = parsed.length > 0 && (solvedCount > 0 || plainOverride != null);
  const exampleSelect = (cls, label = 'Load example') => (
    <select className={cls} value="" onChange={(e) => { loadExample(e.target.value); setMOpts(false); }} aria-label="Load example">
      <option value="">{label}</option>
      {EXAMPLES.map(ex => <option key={ex.id} value={ex.id}>{ex.name}</option>)}
    </select>
  );
  useViewShortcuts({
    search: () => document.getElementById('cg-cipher'),
    run: () => { if (!parsed.length || solving) return false; runSolve(); return undefined; },
    runLabel: 'Auto-solve',
  });

  return (
    <div className="cg" data-mtab={tab} data-msolved={mSolved ? '' : undefined} data-medit={mEdit ? '' : undefined}>
      <div className="cg-head">
        <div>
          <h2>Cryptogram solver</h2>
        </div>
        <div className="cg-tabs" role="tablist">
          <button className={`cg-tab ${tab === 'solve' ? 'active' : ''}`} onClick={() => setTab('solve')}>Solve</button>
          <button className={`cg-tab ${tab === 'encrypt' ? 'active' : ''}`} onClick={() => setTab('encrypt')}>Encrypt</button>
        </div>
      </div>

      {tab === 'encrypt' ? (
        <EncryptPanel onUse={(ct, lang) => { setPuzzle(ct); if (lang === 'pl') setLanguage('pl'); setMapping({}); setLocks(new Set()); setResult(null); setCandidates([]); setTab('solve'); }} />
      ) : (
        <div className="cg-grid">
          {/* ------------------------------------------------ left column */}
          <div className="cg-main">
            <div className="cg-card cg-incard">
              <div className="cg-mline pio-phone-only">
                <span className="cg-label">Ciphertext</span>
                <span className="cg-mline-text">{puzzle}</span>
                <button className="cg-btn" aria-expanded={mEdit} onClick={() => setMEdit(v => !v)}>{mEdit ? 'Done' : 'Edit'}</button>
              </div>
              <div className="cg-row cg-row-between cg-inhead">
                <label className="cg-label" htmlFor="cg-cipher">Ciphertext</label>
                {exampleSelect('cg-select')}
              </div>
              <textarea
                id="cg-cipher"
                className="cg-textarea"
                value={puzzle}
                onChange={(e) => setCipherText(e.target.value)}
                placeholder="Paste the cryptogram here. Letters, digits, symbols or tokens such as 12 5 19 all work."
                rows={4}
                spellCheck={false}
              />
              <div className="cg-msheet" data-open={mOpts ? '' : undefined} style={{ display: 'contents' }} role="group" aria-label="Options">
              <div className="mobile-sheet-head">
                <span>Options</span>
                <button className="cg-btn" onClick={() => setMOpts(false)}>Close</button>
              </div>
              <div className="cg-mex pio-phone-only">{exampleSelect('cg-select')}</div>
              <div className="cg-options">
                <Opt label="Language" value={language} set={setLanguage} opts={LANG_OPTS} />
                <Opt label="Word spaces" value={spaces} set={setSpaces} opts={SPACE_OPTS} />
                <Opt label="Symbols" value={symbolMode} set={setSymbolMode} opts={SYMBOL_OPTS} />
                <Opt label="Case" value={caseMode} set={setCaseMode} opts={CASE_OPTS} />
                <Opt label="Punctuation" value={punctMode} set={setPunctMode} opts={PUNCT_OPTS} />
                <Opt label="Digits" value={digitMode} set={setDigitMode} opts={DIGIT_OPTS} />
              </div>
              <div className="cg-row cg-row-between">
                <label className="cg-label" htmlFor="cg-clues">Clues (optional)</label>
                {parsed.length > 0 && parsed.length < 25 && <span className="cg-clue-hint">Short text: many readings fit - one known word or letter narrows them</span>}
              </div>
              <input
                id="cg-clues"
                className="cg-input"
                value={cluesText}
                onChange={(e) => setCluesText(e.target.value)}
                aria-invalid={clueErrors.length ? true : undefined}
                aria-describedby={clueErrors.length ? 'cg-clues-err' : undefined}
                placeholder="A=E, Q=U, X!=E, crib: ATTACK"
                title="Hard constraints: A=E known letter, X!=E excluded, crib: WORD (the plaintext contains WORD). Locked cells are added automatically."
                spellCheck={false}
              />
              {clueErrors.length > 0 && (
                <ul id="cg-clues-err" className="cg-field-err" role="alert">{clueErrors.map((e, i) => <li key={i}>{e}</li>)}</ul>
              )}
              </div>

              <div className="cg-actions">
                {!solving ? (
                  <button className="cg-btn primary" onClick={runSolve} disabled={!parsed.length}>
                    <Play size={15} /> {locks.size ? 'Solve the rest' : 'Auto-solve'}
                  </button>
                ) : (
                  <button className="cg-btn danger" onClick={stopSolve}><Square size={15} /> Cancel</button>
                )}
                <button className="cg-btn" onClick={undo} disabled={!history.past.length} title="Undo"><Undo2 size={15} /></button>
                <button className="cg-btn" onClick={redo} disabled={!history.future.length} title="Redo"><Redo2 size={15} /></button>
                <button className="cg-btn" onClick={resetMapping} disabled={!solvedCount && !locks.size}><RotateCcw size={15} /> Clear</button>
                <button className="cg-btn" onClick={lockAllSolved} disabled={!solvedCount}><Lock size={15} /> Lock solved</button>
                {locks.size > 0 && <button className="cg-btn" onClick={unlockAll}><Unlock size={15} /> Unlock all</button>}
                {solving && (
                  <span className="cg-progress" aria-live="polite">
                    <span className="cg-progress-bar"><span style={{ width: `${Math.round(progress * 100)}%` }} /></span>
                    {phase === 'homophonic' ? 'Homophonic search (can take a while; Cancel ends it)' : /loading Polish/.test(phase) ? 'Loading the Polish language pack' : `Searching ${Math.round(progress * 100)}%`}
                  </span>
                )}
              </div>
            </div>

            {banner && (
              <div className={`cg-banner kind-${banner.kind}`}>
                <strong>{banner.label}</strong>
                <span>{banner.reason}</span>
                {bannerNext && (bannerNext.kind === 'op'
                  ? <button className="cg-btn cg-banner-next" onClick={() => sendTo('workbench', puzzle, { source: 'substitution', label: nextLabel(bannerNext) })}>Open in Workbench: {nextLabel(bannerNext)}</button>
                  : <span>Next: {nextLabel(bannerNext)}</span>)}
                {result && result.uncertainNote && <span>{result.uncertainNote}</span>}
                {result && result.keyword && <span title="Letters right after the keyword that already follow alphabetical order cannot be told apart from the rest of the alphabet, so the keyword may be longer (e.g. BAYSE or BAYSEC give the same alphabet).">Keyword-mixed alphabet <code>{result.keywordAlphabet}</code>, keyword starts <code>{result.keyword}</code>{result.keywordShift ? `, shift ${result.keywordShift}` : ''}{result.keywordInverse ? ', keyword on the cipher side' : ''}</span>}
                {result && result.language && !result.refused && !result.error && (
                  result.languageUncertain
                    ? <span>Language: <strong>uncertain (English or Polish)</strong></span>
                    : <span>Language: <strong>{LANG_NAMES[result.language] || result.language}</strong>{language === 'auto' && result.languageScores && result.languageScores.length > 1 ? ' (detected)' : ''}</span>
                )}
              </div>
            )}
            {result && result.error && <div className="cg-banner kind-error"><strong>Note</strong><span>{result.error}</span></div>}
            {result && result.warnings && result.warnings.map((w, i) => <div key={i} className="cg-banner kind-warn"><span>{w}</span></div>)}

            <div className="cg-card cg-workspace">
              <div className="cg-row cg-row-between">
                <span className="cg-label">Workspace</span>
                <span className="cg-meta">{solving ? `Solving... ${Math.round(progress * 100)}% - ` : ''}{parsed.length} symbols, {symbols.length} distinct, {solvedCount} mapped{conflicts.size ? `, ${conflicts.size} in conflict` : ''}</span>
              </div>
              {parsed.length === 0 ? (
                <p className="cg-empty">No ciphertext yet.</p>
              ) : plainOverride != null ? (
                <div className="cg-override">
                  <p className="cg-hint">This candidate is not a simple substitution (each position uses a different shift), so it has no symbol mapping. Its plaintext:</p>
                  <div className="cg-plain-block">{plainOverride}</div>
                </div>
              ) : (
                <div className="cg-aligned" onMouseLeave={() => setHoverSym(null)}>
                  {(showAll ? layout.items : capItems(layout.items, VIEW_CAP)).map((it, k) => {
                    if (it.type === 'sep') {
                      if (it.s.includes('\n')) return <span key={k} className="cg-break" />;
                      if (/^\s+$/.test(it.s)) return <span key={k} className="cg-space" />;
                      return <span key={k} className="cg-sep"><span className="cg-c">{it.s}</span><span className="cg-p">{it.s}</span></span>;
                    }
                    return (
                      <span key={k} className={`cg-word ${selWord === it.index ? 'selected' : ''}`}>
                        {it.syms.map(({ s, i }) => {
                          const p = mapping[s];
                          const cls = ['cg-cell'];
                          if (!p) cls.push('unsolved');
                          if (hoverSym === s) cls.push('hover');
                          if (selSym === s) cls.push('sel');
                          if (conflicts.has(s)) cls.push('conflict');
                          if (uncertain.has(s)) cls.push('uncertain');
                          if (locks.has(s)) cls.push('locked');
                          return (
                            <span
                              key={i}
                              className={cls.join(' ')}
                              onMouseEnter={() => setHoverSym(s)}
                              onClick={() => onSymClick(s, it.index)}
                              title={`${s} -> ${p || '?'} (${countOf[s]}x)`}
                            >
                              <span className="cg-c">{s}</span>
                              <span className="cg-p">{p || '?'}</span>
                            </span>
                          );
                        })}
                      </span>
                    );
                  })}
                  {!showAll && parsed.length > VIEW_CAP && (
                    <button className="cg-btn small cg-showall" onClick={() => setShowAll(true)}>Show all {parsed.length} symbols</button>
                  )}
                </div>
              )}
            </div>

            {(candidates.length > 0 || solving) && (
              <div className="cg-card cg-alts">
                <div className="cg-row cg-row-between">
                  <span className="cg-label" title="Click a reading to load it into the mapping">Alternatives{altRows.length ? ` (${altRows.length})` : ''}</span>
                  {hasSegmented && <label className="cg-check"><input type="checkbox" checked={wordBreaks} onChange={(e) => setWordBreaks(e.target.checked)} /> Word breaks</label>}
                </div>
                {result && result.noConfident && (
                  <p className="cg-note" role="status">No confident reading: even the best reading is mostly not words. Check the options, add a clue, or map symbols by hand.</p>
                )}
                {result && !result.noConfident && result.ambiguous && (
                  <p className="cg-note" role="status">{result.languageUncertain ? 'Too short to be unique, and both English and Polish readings fit.' : `${parsed.length < 60 ? 'Too short to be unique' : 'Close readings'}: ${result.closeCount > 1 ? `${result.closeCount} readings` : 'several readings'} score almost the same.`} Pick the one that makes sense, or add a clue and solve again.</p>
                )}
                {candidates.length === 0 ? <p className="cg-empty">Searching...</p> : (
                  <ol className="cg-cands">
                    {altRows.map(({ c, i, variants, single, alts }, row) => (
                      <li key={i} className={`cg-cand ${activeCand === i ? 'active' : ''}`}>
                        <button onClick={() => { setHistory(h => ({ past: [...h.past, snapshot()], future: [] })); applyCandidate(c, i, mapping, locks); }}
                          title={single ? `Also: ${variants.map(v => v.c.plaintext).join(' / ')}` : undefined}>
                          <span className="cg-cand-rank">{row + 1}</span>
                          <span className="cg-cand-text">{rowText(c, row ? alts : null, row === 0)}</span>
                          <span className="cg-cand-score" title="Score: dictionary coverage plus language fit (higher is better)">{Number.isFinite(c.cross) ? c.cross.toFixed(2) : ''}</span>
                          <span className="cg-cand-lang" title={c.label}>{LANG_TAG[c.language] || ''}{c.method && c.method !== 'substitution' ? ` ${c.method}` : ''}</span>
                        </button>
                        {!single && variants.map(v => (
                          <div key={v.i} className={`cg-cand-var ${activeCand === v.i ? 'active' : ''}`}>
                            <button onClick={() => { setHistory(h => ({ past: [...h.past, snapshot()], future: [] })); applyCandidate(v.c, v.i, mapping, locks); }}>
                              <span className="cg-cand-rank" />
                              <span className="cg-cand-text">{rowText(v.c, null, false)}</span>
                              <span className="cg-cand-score">{Number.isFinite(v.c.cross) ? v.c.cross.toFixed(2) : ''}</span>
                              <span className="cg-cand-lang" />
                            </button>
                          </div>
                        ))}
                      </li>
                    ))}
                  </ol>
                )}
              </div>
            )}

            {parsed.length > 0 && (
              <div className="cg-card cg-plaincard">
                <div className="cg-row cg-row-between">
                  <span className="cg-label">Plaintext</span>
                  <CopySaveSend copy={() => shownPlain} save={{ name: 'plaintext.txt', data: () => shownPlain }} send={{ getValue: () => shownPlain, meta: { name: 'plaintext.txt' } }} />
                </div>
                {result && result.restored && plainOverride == null && activeCand === 0 && (
                  <label className="cg-check cg-mt"><input type="checkbox" checked={restoreDia} onChange={(e) => setRestoreDia(e.target.checked)} /> Restore Polish diacritics (dictionary)</label>
                )}
                <div className="cg-plain-block">{markUncertain(shownPlain, parsed, plainOverride == null ? uncertain : null)}</div>

                {segmented && (
                  <>
                    <span className="cg-label cg-mt">Best word segmentation</span>
                    <div className="cg-plain-block">{segmented}</div>
                  </>
                )}
              </div>
            )}
          </div>

          {/* ------------------------------------------------ right column */}
          <div className="cg-side" data-open={mTools ? '' : undefined}>
            <div className="mobile-sheet-head">
              <span>Tools</span>
              <button className="cg-btn" onClick={() => setMTools(false)}>Close</button>
            </div>
            <div className="cg-side-tabs" role="tablist">
              {[['mapping', 'Mapping'], ['pattern', 'Word pattern'], ['stats', 'Statistics'], ['export', 'Export']].map(([id, label]) => (
                <button key={id} className={`cg-side-tab ${sideTab === id ? 'active' : ''}`} onClick={() => setSideTab(id)}>{label}</button>
              ))}
            </div>

            {sideTab === 'mapping' && (
              <div className="cg-card cg-side-card">
                <label className="cg-label" htmlFor="cg-pairs">Add mappings</label>
                <div className="cg-row">
                  <input
                    id="cg-pairs"
                    className="cg-input"
                    value={pairInput}
                    onChange={(e) => { setPairInput(e.target.value); setPairMsg(''); }}
                    onKeyDown={(e) => { if (e.key === 'Enter') submitPairs(); }}
                    placeholder="A=2, C=B; 7=E"
                    spellCheck={false}
                  />
                  <button className="cg-btn" onClick={submitPairs} disabled={!pairInput.trim()}>Apply</button>
                </div>
                {pairMsg && <small className="cg-hint cg-warn" role="alert">{pairMsg}</small>}
                <div className="cg-row cg-row-between cg-mt">
                  <span className="cg-meta">{symbols.length} symbols</span>
                  <select className="cg-select small" value={sortBy} onChange={(e) => setSortBy(e.target.value)} aria-label="Sort cells">
                    <option value="freq">By frequency</option>
                    <option value="alpha">By symbol</option>
                    <option value="plain">By plaintext</option>
                  </select>
                </div>
                {symbols.length === 0 ? <p className="cg-empty">No symbols yet.</p> : (
                  <div className="cg-map-grid">
                    {sortedSymbols.map(s => (
                      <div key={s} className={`cg-map-cell ${conflicts.has(s) ? 'conflict' : ''} ${uncertain.has(s) ? 'uncertain' : ''} ${selSym === s ? 'sel' : ''} ${hoverSym === s ? 'hover' : ''}`}
                        onMouseEnter={() => setHoverSym(s)} onMouseLeave={() => setHoverSym(null)}>
                        <span className="cg-map-sym" title={`${countOf[s]} occurrences`}>{s}</span>
                        <input
                          ref={(el) => { cellRefs.current[s] = el; }}
                          className="cg-map-input"
                          value={mapping[s] || ''}
                          placeholder="?"
                          onFocus={() => setSelSym(s)}
                          onChange={(e) => setCell(s, e.target.value)}
                          spellCheck={false}
                          aria-label={`Plaintext for ${s}`}
                        />
                        <span className="cg-map-count">{countOf[s]}</span>
                        <button className={`cg-lock ${locks.has(s) ? 'on' : ''}`} onClick={() => toggleLock(s)} title={locks.has(s) ? 'Locked: auto-solve keeps it' : 'Lock this cell'} aria-label={`Lock ${s}`}>
                          {locks.has(s) ? <Lock size={12} /> : <Unlock size={12} />}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
                {conflicts.size > 0 && <p className="cg-hint">Highlighted: two symbols map to the same letter.</p>}

                <span className="cg-label cg-mt">Import / export mapping</span>
                <MappingIO text={pairsToText(mapping, symbols)} onImport={(t) => pairFeedback(applyPairs(t, true))} copy={copy} copied={copied} />
              </div>
            )}

            {sideTab === 'pattern' && patternResult && patternResult.loading && (
              <div className="cg-card cg-side-card"><p className="cg-empty">Loading the Polish dictionary...</p></div>
            )}
            {sideTab === 'pattern' && !(patternResult && patternResult.loading) && (
              <div className="cg-card cg-side-card">
                {!selectedWord ? (
                  <p className="cg-empty">Click a word in the workspace to see the dictionary words that fit its letter pattern and the current mapping.</p>
                ) : (
                  <>
                    <div className="cg-row cg-row-between">
                      <span className="cg-pattern-word">{selectedWord.join(parsed.tokenMode ? ' ' : '')}</span>
                      <label className="cg-check"><input type="checkbox" checked={strictPattern} onChange={(e) => setStrictPattern(e.target.checked)} /> Skip letters used elsewhere</label>
                    </div>
                    <div className="cg-row cg-mt">
                      <input className="cg-input small" value={wordIs} onChange={(e) => { setWordIs(e.target.value); setWordIsMsg(''); }}
                        onKeyDown={(e) => { if (e.key === 'Enter') applyWordIs(); }}
                        placeholder="This word is..." title="Type the plaintext of this word: its letters are locked as hard constraints for the next solve" spellCheck={false} />
                      <button className="cg-btn small" onClick={applyWordIs} disabled={!wordIs.trim()}><Lock size={14} /> Lock word</button>
                    </div>
                    {wordIsMsg && <small className="cg-hint cg-warn" role="alert">{wordIsMsg}</small>}
                    <p className="cg-meta">
                      Pattern {(() => { const ids = new Map(); return selectedWord.map(s => { if (!ids.has(s)) ids.set(s, ids.size); return String.fromCharCode(65 + ids.get(s)); }).join(''); })()}
                      {patternResult ? ` - ${patternResult.matches.length} match${patternResult.matches.length === 1 ? '' : 'es'} (of ${patternResult.total} words with this pattern), most frequent first` : ''}
                    </p>
                    {patternResult && patternResult.matches.length === 0 && <p className="cg-empty">No dictionary word fits. It may be a name or a rare word, or a mapped letter is wrong.</p>}
                    <div className="cg-pattern-list">
                      {patternResult && patternResult.matches.map(m => (
                        <button key={m.word} className="cg-pattern-item" onClick={() => applyWord(m.word)} title="Apply these letters to the mapping">{m.word}</button>
                      ))}
                    </div>
                  </>
                )}
              </div>
            )}

            {sideTab === 'stats' && <StatsPanel stats={stats} tokenMode={parsed.tokenMode} />}

            {sideTab === 'export' && (
              <div className="cg-card cg-side-card">
                <ExportBlock label="Plaintext" text={plaintext} id="x-plain" copy={copy} copied={copied} />
                <ExportBlock label="Key table (symbol, plaintext, count)" text={keyTable} id="x-table" copy={copy} copied={copied} />
                <ExportBlock label="char_substitute from / to lists" text={`from: ${fromList}\nto:   ${toList}`} id="x-fromto" copy={copy} copied={copied}
                  note={singleCharPairs.length < solvedCount ? 'Only single-character symbol to single-character mappings fit the from/to lists; the others are left out.' : null} />
                <ExportBlock label="Recipe step (paste into the recipe code editor)" text={recipeJson} id="x-recipe" copy={copy} copied={copied} />
              </div>
            )}
            <details className="cg-sources">
              <summary>Data sources</summary>
              <p>{LANG_CREDIT}</p>
              <p>The frequency, word-pair and letter-sequence data derived from these sources is shared under CC BY-SA 4.0.</p>
              <ul>
                {LANG_SOURCES.map(([name, url]) => <li key={url}><a href={url} target="_blank" rel="noreferrer">{name}</a></li>)}
              </ul>
            </details>
          </div>
        </div>
      )}
      {tab === 'solve' && (
        <div className="mobile-bar cg-mbar">
          {!puzzle.trim() ? (
            <>
              <button className="mobile-bar-btn" onClick={pasteMobile}><ClipboardPaste size={15} aria-hidden="true" /> Paste</button>
              {exampleSelect('mobile-bar-btn cg-mbar-select', 'Example')}
              <button className="mobile-bar-btn primary" disabled><Play size={15} aria-hidden="true" /> Auto-solve</button>
            </>
          ) : (
            <>
              {!solving
                ? <button className="mobile-bar-btn primary" onClick={runSolve} disabled={!parsed.length}><Play size={15} aria-hidden="true" /> {locks.size ? 'Solve rest' : 'Auto-solve'}</button>
                : <button className="mobile-bar-btn primary" onClick={stopSolve}><Square size={15} aria-hidden="true" /> Cancel</button>}
              <button className="mobile-bar-btn" onClick={() => setMOpts(true)}><SlidersHorizontal size={15} aria-hidden="true" /> Options</button>
              <button className="mobile-bar-btn" onClick={() => setMTools(true)}><Wrench size={15} aria-hidden="true" /> Tools</button>
            </>
          )}
        </div>
      )}
    </div>
  );
}

function Opt({ label, value, set, opts }) {
  return (
    <label className="cg-opt">
      <span>{label}</span>
      <select className="cg-select small" value={value} onChange={(e) => set(e.target.value)}>
        {opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
      </select>
    </label>
  );
}

function MappingIO({ text, onImport, copy, copied }) {
  const [draft, setDraft] = useState('');
  const [msg, setMsg] = useState('');
  return (
    <div className="cg-io">
      <textarea className="cg-textarea small" value={draft} onChange={(e) => { setDraft(e.target.value); setMsg(''); }} placeholder="Paste a whole mapping (A=E, B=T, ...) to replace the current one" rows={3} spellCheck={false} />
      <div className="cg-row">
        <button className="cg-btn" onClick={() => { const m = onImport(draft); setMsg(m || ''); if (!m) setDraft(''); }} disabled={!draft.trim()}><ArrowDownToLine size={14} /> Import (replace)</button>
        <button className="cg-btn" onClick={() => copy('map', text)} disabled={!text}>{copied === 'map' ? <Check size={14} /> : <Copy size={14} />} Copy current</button>
      </div>
      {msg && <small className="cg-hint cg-warn" role="alert">{msg}</small>}
    </div>
  );
}

function ExportBlock({ label, text, id, copy, copied, note }) {
  return (
    <div className="cg-export">
      <div className="cg-row cg-row-between">
        <span className="cg-label">{label}</span>
        <button className="cg-btn small" onClick={() => copy(id, text)} disabled={!text}>{copied === id ? <Check size={14} /> : <Copy size={14} />} Copy</button>
      </div>
      <pre className="cg-pre">{text || ' '}</pre>
      {note && <small className="cg-hint">{note}</small>}
    </div>
  );
}

function StatsPanel({ stats, tokenMode }) {
  if (!stats) return <div className="cg-card cg-side-card"><p className="cg-empty">No ciphertext yet.</p></div>;
  const maxPct = Math.max(...stats.freq.map(f => f.pct), ENGLISH_SORTED[0] * 100);
  const maxWl = Math.max(1, ...stats.wordLengths.map(w => w.count));
  return (
    <div className="cg-card cg-side-card">
      <div className="cg-kv">
        <span>Symbols</span><b>{stats.length}</b>
        <span>Distinct</span><b>{stats.distinct}</b>
        <span>Index of coincidence</span><b>{stats.ic.toFixed(4)} <em>(English 0.066, random 0.038)</em></b>
        <span>Entropy</span><b>{stats.entropy.toFixed(2)} bits/symbol</b>
      </div>
      <span className="cg-label cg-mt">Frequency vs English (by rank)</span>
      <div className="cg-freq">
        {stats.freq.map((f, i) => (
          <div key={f.sym} className="cg-freq-row" title={`${f.sym}: ${f.count} (${f.pct.toFixed(1)}%), English rank ${i + 1}: ${((ENGLISH_SORTED[i] || 0) * 100).toFixed(1)}%`}>
            <span className="cg-freq-sym">{f.sym}</span>
            <span className="cg-freq-bars">
              <span className="cg-freq-obs" style={{ width: `${(f.pct / maxPct) * 100}%` }} />
              {i < 26 && <span className="cg-freq-exp" style={{ left: `${((ENGLISH_SORTED[i] * 100) / maxPct) * 100}%` }} />}
            </span>
            <span className="cg-freq-num">{f.pct.toFixed(1)}</span>
          </div>
        ))}
      </div>
      <small className="cg-hint">Bar: observed share. Tick: English letter share at the same rank (E, T, A, O, I, N...).</small>
      <div className="cg-stat-cols">
        <div>
          <span className="cg-label cg-mt">Digrams</span>
          <ul className="cg-list">{stats.bigrams.length ? stats.bigrams.map(b => <li key={b.g}><code>{b.g}</code> {b.c}</li>) : <li>none repeated</li>}</ul>
        </div>
        <div>
          <span className="cg-label cg-mt">Trigrams</span>
          <ul className="cg-list">{stats.trigrams.length ? stats.trigrams.map(b => <li key={b.g}><code>{b.g}</code> {b.c}</li>) : <li>none repeated</li>}</ul>
        </div>
        <div>
          <span className="cg-label cg-mt">Doubles</span>
          <ul className="cg-list">{stats.doubles.length ? stats.doubles.map(d => <li key={d.s}><code>{tokenMode ? `${d.s} ${d.s}` : d.s + d.s}</code> {d.c}</li>) : <li>none</li>}</ul>
        </div>
      </div>
      <span className="cg-label cg-mt">Word lengths</span>
      {stats.wordLengths.length ? (
        <div className="cg-wl">
          {stats.wordLengths.map(w => (
            <div key={w.len} className="cg-wl-col" title={`${w.count} word(s) of ${w.len}`}>
              <span className="cg-wl-bar" style={{ height: `${(w.count / maxWl) * 100}%` }} />
              <span className="cg-wl-len">{w.len}</span>
            </div>
          ))}
        </div>
      ) : <p className="cg-empty">No word boundaries.</p>}
      <span className="cg-label cg-mt">Repeated sequences</span>
      {stats.repeats.length ? (
        <>
          <ul className="cg-list cg-repeats">
            {stats.repeats.map(r => <li key={r.seq}><code>{r.seq}</code> at {r.positions.join(', ')} (spacing {r.spacings.join(', ')})</li>)}
          </ul>
          {stats.factors.length > 0 && <p className="cg-meta">Most common spacing factors (polyalphabetic key length hints): {stats.factors.map(f => `${f.f} (${f.c})`).join(', ')}</p>}
        </>
      ) : <p className="cg-empty">No repeated sequences of 3 or more symbols.</p>}
    </div>
  );
}

function EncryptPanel({ onUse }) {
  const [plain, setPlain] = useState('');
  const [encLang, setEncLang] = useState('en');
  const [keyMode, setKeyMode] = useState('keyword');
  const [keyword, setKeyword] = useState('BAYSEC');
  const [alphabet, setAlphabet] = useState(() => randomAlphabet());
  useEffect(() => { setAlphabet(randomAlphabet(undefined, PLAIN_ALPHABETS[encLang])); }, [encLang]);
  const [keepSpaces, setKeepSpaces] = useState(true);
  const [keepPunct, setKeepPunct] = useState(true);
  const [groups, setGroups] = useState(false);
  const [copied, copy] = useCopy();
  const res = useMemo(() => encryptCryptogram(plain, {
    lang: encLang,
    keyword: keyMode === 'keyword' ? (keyword || 'A') : undefined,
    alphabet: keyMode === 'random' ? alphabet : undefined,
    keepSpaces, keepPunct, groups: !keepSpaces && groups ? 5 : 0,
  }), [plain, encLang, keyMode, keyword, alphabet, keepSpaces, keepPunct, groups]);
  return (
    <div className="cg-card cg-encrypt">
      <label className="cg-label" htmlFor="cg-plain">Plaintext</label>
      <textarea id="cg-plain" className="cg-textarea" rows={4} value={plain} onChange={(e) => setPlain(e.target.value)} placeholder="Type the message to turn into a cryptogram" />
      <div className="cg-options">
        <label className="cg-opt"><span>Alphabet</span>
          <select className="cg-select small" value={encLang} onChange={(e) => setEncLang(e.target.value)}>
            <option value="en">English (26 letters)</option>
            <option value="pl">Polish (35 letters with diacritics)</option>
          </select>
        </label>
        <label className="cg-opt"><span>Key</span>
          <select className="cg-select small" value={keyMode} onChange={(e) => setKeyMode(e.target.value)}>
            <option value="keyword">Keyword alphabet</option>
            <option value="random">Random alphabet</option>
          </select>
        </label>
        {keyMode === 'keyword' ? (
          <label className="cg-opt"><span>Keyword</span><input className="cg-input small" value={keyword} onChange={(e) => setKeyword(e.target.value)} spellCheck={false} /></label>
        ) : (
          <button className="cg-btn" onClick={() => setAlphabet(randomAlphabet(undefined, PLAIN_ALPHABETS[encLang]))}><Shuffle size={14} /> New random key</button>
        )}
        <label className="cg-check"><input type="checkbox" checked={keepSpaces} onChange={(e) => setKeepSpaces(e.target.checked)} /> Keep spaces</label>
        <label className="cg-check"><input type="checkbox" checked={keepPunct} onChange={(e) => setKeepPunct(e.target.checked)} /> Keep punctuation</label>
        {!keepSpaces && <label className="cg-check"><input type="checkbox" checked={groups} onChange={(e) => setGroups(e.target.checked)} /> 5-letter groups</label>}
      </div>
      <div className="cg-kv cg-mt">
        <span>Plain</span><b><code>{res.plainAlphabet}</code></b>
        <span>Cipher</span><b><code>{res.alphabet}</code></b>
      </div>
      <div className="cg-row cg-row-between cg-mt">
        <span className="cg-label">Cryptogram</span>
        <span className="cg-row">
          <button className="cg-btn small" onClick={() => copy('ct', res.ciphertext)} disabled={!res.ciphertext}>{copied === 'ct' ? <Check size={14} /> : <Copy size={14} />} Copy</button>
          <button className="cg-btn small primary" onClick={() => onUse(res.ciphertext, encLang)} disabled={!res.ciphertext}>Solve this</button>
        </span>
      </div>
      <div className="cg-plain-block">{res.ciphertext || ' '}</div>
    </div>
  );
}

export default SubstitutionSolver;
