// Shell tests: view <-> URL state and history, the Send to bus, the shortcut
// registry and key classification, the verdict scale, Data view observations
// and the JWT timeline label layout.
// Run with: node tests/shell.test.mjs

import { parseView, viewParam, urlWithView, initialView, createViewHistory, viewName } from '../src/lib/shared/viewState.js';
import { sendTo, onSend, takePending, peekPending, consumed, toSendValue, sendSize, sendBytes, sendText, sendFile, targetForTab, SEND_TARGETS, _resetBus } from '../src/lib/shared/sendTo.js';
import { registerView, viewEntry, classifyKey, isTypingTarget, onRegistryChange, keyLabel, GLOBAL_SHORTCUTS, _resetShortcuts } from '../src/lib/shared/shortcuts.js';
import { normalizeVerdict, verdictLabel } from '../src/lib/shared/verdict.js';
import { observe, observeNote, usSpelling, stripDevWording, limitOptions, applyLimit } from '../src/components/structured/observations.js';
import { layoutLabels } from '../src/components/structured/timeline.js';

let pass = 0;
let fail = 0;
const failures = [];
function ok(name, cond, detail = '') {
  if (cond) { pass++; console.log(`  PASS  ${name}`); }
  else { fail++; failures.push(`${name}${detail ? ' :: ' + detail : ''}`); console.log(`  FAIL  ${name}${detail ? ' :: ' + detail : ''}`); }
}
const eq = (name, a, b) => ok(name, JSON.stringify(a) === JSON.stringify(b), `got ${JSON.stringify(a)} expected ${JSON.stringify(b)}`);

// ---- view state ---------------------------------------------------------------
console.log('view state');
eq('parse files', parseView('?view=files'), { tab: 'binary', mode: null });
eq('parse binary alias', parseView('?view=binary'), { tab: 'binary', mode: null });
eq('parse data', parseView('?view=data&x=1'), { tab: 'structured', mode: null });
eq('parse graph', parseView('?view=graph'), { tab: 'encoder', mode: 'graph' });
eq('parse linear', parseView('?view=linear'), { tab: 'encoder', mode: 'linear' });
eq('parse case-insensitive', parseView('?view=Steganography'), { tab: 'steganography', mode: null });
eq('parse unknown', parseView('?view=nope'), null);
eq('parse none', parseView(''), null);
eq('parse URLSearchParams', parseView(new URLSearchParams('view=substitution')), { tab: 'substitution', mode: null });
eq('param encoder linear', viewParam('encoder', 'linear'), 'linear');
eq('param encoder graph', viewParam('encoder', 'graph'), 'graph');
eq('param binary', viewParam('binary'), 'files');
eq('param structured', viewParam('structured', 'graph'), 'data');
eq('url keeps query and hash', urlWithView('/app/?a=1&view=files#recipe=xyz', 'structured'), '/app/?a=1&view=data#recipe=xyz');
eq('url adds view', urlWithView('http://h:3000/?q=2', 'encoder', 'graph'), '/?q=2&view=graph');
eq('url no query', urlWithView('/', 'substitution'), '/?view=substitution');
eq('initial default', initialView(''), { tab: 'encoder', mode: 'linear' });
eq('initial graph', initialView('?view=graph'), { tab: 'encoder', mode: 'graph' });
eq('initial files keeps fallback mode', initialView('?view=files'), { tab: 'binary', mode: 'linear' });
for (const tab of ['encoder', 'substitution', 'steganography', 'binary', 'structured']) {
  for (const mode of ['linear', 'graph']) {
    const v = parseView(`?view=${viewParam(tab, mode)}`);
    ok(`round trip ${tab}/${mode}`, v && v.tab === tab && (tab !== 'encoder' || v.mode === mode));
  }
}
eq('view name', [viewName('encoder', 'graph'), viewName('binary'), viewName('structured')], ['Workbench - Graph', 'Files', 'Data']);

// history controller with a fake window
function fakeWindow(href) {
  const u = new URL(href);
  const stack = [{ path: u.pathname + u.search + u.hash }];
  let idx = 0;
  const listeners = new Set();
  const win = {
    location: {},
    history: {
      pushState(_s, _t, path) { stack.splice(idx + 1); stack.push({ path }); idx++; sync(); },
      replaceState(_s, _t, path) { stack[idx] = { path }; sync(); },
    },
    addEventListener(t, fn) { if (t === 'popstate') listeners.add(fn); },
    removeEventListener(t, fn) { if (t === 'popstate') listeners.delete(fn); },
    back() { if (idx > 0) { idx--; sync(); for (const fn of [...listeners]) fn(); } },
    forward() { if (idx < stack.length - 1) { idx++; sync(); for (const fn of [...listeners]) fn(); } },
    get length() { return stack.length; },
    listeners,
  };
  function sync() {
    const x = new URL(stack[idx].path, 'http://h');
    win.location.pathname = x.pathname; win.location.search = x.search; win.location.hash = x.hash;
  }
  sync();
  return win;
}
{
  const win = fakeWindow('http://h/?x=1#recipe=abc');
  const popped = [];
  const h = createViewHistory(win, (v) => popped.push(v));
  h.replace('encoder', 'linear');
  eq('replace sets view, keeps rest', win.location.search + win.location.hash, '?x=1&view=linear#recipe=abc');
  eq('replace adds no entry', win.length, 1);
  ok('push changes', h.push('binary', 'linear'));
  ok('push same is no-op', !h.push('binary', 'linear'));
  h.push('encoder', 'graph');
  eq('stack length', win.length, 3);
  eq('url graph', win.location.search, '?x=1&view=graph');
  win.back();
  eq('back -> files', popped[popped.length - 1], { tab: 'binary', mode: null });
  ok('after back, push of the popped view is a no-op (no duplicate entry)', !h.push('binary', 'graph'));
  win.back();
  eq('back -> linear', popped[popped.length - 1], { tab: 'encoder', mode: 'linear' });
  win.forward();
  eq('forward -> files', popped[popped.length - 1], { tab: 'binary', mode: null });
  ok('hash kept through history', win.location.hash === '#recipe=abc');
  h.dispose();
  eq('dispose removes listener', win.listeners.size, 0);
}
{
  const win = fakeWindow('http://h/');
  const popped = [];
  const h = createViewHistory(win, (v) => popped.push(v));
  win.history.pushState(null, '', '/?other=1');
  win.history.pushState(null, '', '/?view=data');
  win.back();
  eq('entry without view pops to Linear', popped[0], { tab: 'encoder', mode: 'linear' });
  h.dispose();
}

// ---- send to bus ------------------------------------------------------------------
console.log('send to');
_resetBus();
{
  const t = toSendValue('hello');
  eq('text value', [t.kind, t.text, t.name, t.type], ['text', 'hello', 'text.txt', 'text/plain']);
  const b = toSendValue(new Uint8Array([1, 2, 3]), { name: 'a.bin' });
  eq('bytes value', [b.kind, b.bytes.length, b.name, b.type], ['bytes', 3, 'a.bin', 'application/octet-stream']);
  const ab = toSendValue(new Uint8Array([9, 8]).buffer);
  eq('ArrayBuffer value', [ab.kind, Array.from(ab.bytes)], ['bytes', [9, 8]]);
  const pv = toSendValue({ kind: 'bytes', bytes: new Uint8Array([7]), name: 'x.png', mime: 'image/png' });
  eq('pipeline bytes value keeps name / mime', [pv.kind, pv.name, pv.type], ['bytes', 'x.png', 'image/png']);
  const blob = new Blob(['abc'], { type: 'text/plain' });
  const fv = toSendValue(blob, { name: 'b.txt' });
  eq('blob value', [fv.kind, fv.name, fv.type], ['file', 'b.txt', 'text/plain']);
  eq('size text utf8', sendSize(toSendValue('é')), 2);
  eq('size file', sendSize(fv), 3);
  eq('bytes of text', Array.from(await sendBytes(toSendValue('AB'))), [65, 66]);
  eq('text of bytes', await sendText(toSendValue(new Uint8Array([104, 105]))), 'hi');
  eq('text of binary is null', await sendText(toSendValue(new Uint8Array([0, 1]))), null);
  eq('text of file', await sendText(fv), 'abc');
  const f = sendFile(toSendValue(new Uint8Array([1, 2]), { name: 'c.bin', type: 'application/x-test' }));
  eq('as File', [f.name, f.type, f.size], ['c.bin', 'application/x-test', 2]);
  let threw = false; try { toSendValue(null); } catch { threw = true; }
  ok('null value throws', threw);
}
{
  const got = [];
  const off = onSend((m) => got.push(m));
  const m1 = sendTo('data', '{"a":1}', { source: 'workbench' });
  eq('listener receives', [got.length, got[0].target, got[0].text, got[0].source], [1, 'data', '{"a":1}', 'workbench']);
  ok('message has id and time', m1.id > 0 && typeof m1.at === 'number');
  ok('pending kept until consumed', peekPending('data') === m1);
  consumed(m1);
  ok('consumed clears pending', peekPending('data') === null);
  const m2 = sendTo('files', new Uint8Array([1]));
  const m3 = sendTo('files', new Uint8Array([2]));
  ok('newest pending wins', takePending('files') === m3 && takePending('files') === null);
  consumed(m2);
  ok('stale consume is harmless', peekPending('files') === null);
  off();
  sendTo('steganography', 'x');
  eq('unsubscribed listener not called', got.length, 3);
  let threw = false; try { sendTo('nowhere', 'x'); } catch { threw = true; }
  ok('unknown target throws', threw);
  const bad = onSend(() => { throw new Error('boom'); });
  const origErr = console.error; console.error = () => {};
  let ok2 = true; try { sendTo('workbench', 'y'); } catch { ok2 = false; }
  console.error = origErr;
  ok('a failing listener does not break the sender', ok2);
  bad();
  eq('targets', SEND_TARGETS.map((t) => t.id), ['workbench', 'files', 'data', 'steganography', 'substitution']);
  eq('target for tab', [targetForTab('encoder'), targetForTab('binary'), targetForTab('structured'), targetForTab('substitution'), targetForTab('nope')], ['workbench', 'files', 'data', 'substitution', null]);
  const st = sendTo('substitution', 'XLI UYMGO');
  eq('substitution text', [st.kind, st.text], ['text', 'XLI UYMGO']);
  const sb = sendTo('substitution', new TextEncoder().encode('ABC DEF'));
  eq('substitution decodes UTF-8 bytes', [sb.kind, sb.text, sb.type], ['text', 'ABC DEF', 'text/plain']);
  let binThrew = false; try { sendTo('substitution', new Uint8Array([0, 255])); } catch { binThrew = true; }
  ok('substitution refuses binary', binThrew);
  let blobThrew = false; try { sendTo('substitution', new Blob(['x'])); } catch { blobThrew = true; }
  ok('substitution refuses a Blob (cannot read synchronously)', blobThrew);
}

// ---- shortcuts ----------------------------------------------------------------------
console.log('shortcuts');
_resetShortcuts();
{
  const el = (tagName, extra = {}) => ({ tagName, ...extra });
  const k = (key, o = {}) => ({ key, ctrlKey: false, metaKey: false, altKey: false, shiftKey: false, target: el('BODY'), defaultPrevented: false, ...o });
  eq('/ on body', classifyKey(k('/')), 'search');
  eq('? on body', classifyKey(k('?', { shiftKey: true })), 'help');
  eq('Ctrl+Enter', classifyKey(k('Enter', { ctrlKey: true })), 'run');
  eq('Cmd+Enter', classifyKey(k('Enter', { metaKey: true })), 'run');
  eq('Ctrl+Enter in textarea still runs', classifyKey(k('Enter', { ctrlKey: true, target: el('TEXTAREA') })), 'run');
  eq('Esc in input', classifyKey(k('Escape', { target: el('INPUT', { type: 'text' }) })), 'escape');
  eq('/ in input is typing', classifyKey(k('/', { target: el('INPUT', { type: 'text' }) })), null);
  eq('? in textarea is typing', classifyKey(k('?', { target: el('TEXTAREA') })), null);
  eq('/ in contenteditable is typing', classifyKey(k('/', { target: el('DIV', { isContentEditable: true }) })), null);
  eq('/ on a checkbox is a shortcut', classifyKey(k('/', { target: el('INPUT', { type: 'checkbox' }) })), 'search');
  eq('/ on a button is a shortcut', classifyKey(k('/', { target: el('BUTTON') })), 'search');
  eq('Ctrl+/ ignored', classifyKey(k('/', { ctrlKey: true })), null);
  eq('Alt+Enter ignored', classifyKey(k('Enter', { altKey: true, ctrlKey: true })), null);
  eq('plain Enter ignored', classifyKey(k('Enter')), null);
  eq('handled by the view first', classifyKey(k('/', { defaultPrevented: true })), null);
  eq('IME composition ignored', classifyKey(k('Enter', { ctrlKey: true, isComposing: true })), null);
  ok('typing target select', isTypingTarget(el('SELECT')));
  ok('typing target number input', isTypingTarget(el('INPUT', { type: 'number' })));
  ok('not typing target range', !isTypingTarget(el('INPUT', { type: 'range' })));

  let changes = 0;
  const offChange = onRegistryChange(() => changes++);
  let ran = 0;
  let searched = 0;
  const un1 = registerView('data', { search: () => { searched++; }, run: () => { ran++; }, runLabel: 'Parse now', shortcuts: [{ keys: 'Enter', label: 'Next match' }] });
  const un2 = registerView('data', { shortcuts: [{ keys: 'Esc', label: 'Clear search' }, { keys: 'Enter', label: 'Next match' }] });
  const e = viewEntry('data');
  e.run(); e.search();
  eq('entry merged', [ran, searched, e.runLabel, e.shortcuts.map((s) => s.keys)], [1, 1, 'Parse now', ['Enter', 'Esc']]);
  const un3 = registerView('data', { run: () => { ran += 10; }, runLabel: 'Newer' });
  viewEntry('data').run();
  eq('newest action wins', [ran, viewEntry('data').runLabel], [11, 'Newer']);
  un3();
  viewEntry('data').run();
  eq('unregister restores the previous action', ran, 12);
  un1(); un2();
  eq('empty after unregister', viewEntry('data'), { search: null, run: null, runLabel: '', shortcuts: [] });
  ok('registry change notifications', changes === 6, `changes ${changes}`);
  offChange();
  eq('views are separate', viewEntry('files').run, null);
  eq('key label on Apple', keyLabel('Ctrl+Enter', true), 'Cmd+Enter');
  eq('key label elsewhere', keyLabel('Ctrl+Enter', false), 'Ctrl+Enter');
  ok('global list has the four keys', ['/', 'Ctrl+Enter', '?', 'Esc'].every((x) => GLOBAL_SHORTCUTS.some((g) => g.keys === x)));
}

// ---- verdict scale --------------------------------------------------------------------
console.log('verdicts');
eq('risk words', ['HIGH', 'critical', 'Medium', 'warning', 'low', 'info', 'whatever'].map(normalizeVerdict), ['high', 'high', 'medium', 'medium', 'low', 'info', 'info']);
eq('detector words', ['detected', 'clean', 'possible', 'Not found', 'not_found', 'inconclusive', 'Worth a look', 'hit'].map(normalizeVerdict), ['found', 'not-found', 'inconclusive', 'not-found', 'not-found', 'inconclusive', 'inconclusive', 'found']);
eq('labels sentence case', ['high', 'not-found', 'found', 'info'].map(verdictLabel), ['High', 'Not found', 'Found', 'Info']);

// ---- Data view observations ---------------------------------------------------------------
console.log('observations');
{
  const jwt = observe({ severity: 'medium', title: 'Token expired', detail: 'exp 2026-12-09T22:18:19Z (13 hours ago).', path: 'payload.exp' });
  eq('expired token -> observation', [jwt.title, jwt.detail, jwt.severity, jwt.path], ['Expired 13 h ago', 'exp 2026-12-09T22:18:19Z', 'medium', 'payload.exp']);
  const cert = observe({ severity: 'medium', title: 'Certificate expired', detail: 'notAfter 2020-01-01T00:00:00.000Z (2000 days ago).' });
  eq('expired certificate', cert.title, 'Certificate expired 2000 days ago');
  const nbf = observe({ severity: 'medium', title: 'Token not yet valid', detail: 'nbf 2030-01-01T00:00:00Z (in 3 hours).' });
  eq('not yet valid', nbf.title, 'Not valid for another 3 h');
  const pk = observe({ severity: 'high', title: 'Dangerous callable imported: posix.system', detail: 'Loading this pickle resolves posix.system (offset 11).', path: 'offset 11' });
  eq('pickle import', pk.title, 'Imports posix.system (runs a command on load)');
  eq('pickle import detail', pk.detail, 'Resolved on load (offset 11).');
  eq('pickle import (not a command)', observe({ severity: 'high', title: 'Dangerous callable imported: builtins.getattr' }).title, 'Imports builtins.getattr (called on load)');
  eq('pickle subprocess', observe({ severity: 'high', title: 'Dangerous callable imported: subprocess.Popen' }).title, 'Imports subprocess.Popen (runs a command on load)');
  eq('pickle call', observe({ severity: 'high', title: 'Call to posix.system', detail: "posix.system('id')" }).title, 'Calls posix.system on load');
  const bomb = observe({ severity: 'high', title: 'possible decompression bomb', detail: 'inflated size over 268435456 bytes at gzip; showing what was decoded up to the limit. Raise opts.limits to decode further.' });
  eq('bomb wording', [bomb.title, bomb.limit, /opts\.limits|Raise/.test(bomb.detail)], ['Decoding stopped at the size limit', 'size', false]);
  const nest = observe({ severity: 'low', title: 'nesting limit reached', detail: 'Values nested deeper than 512 levels are not expanded (3 subtrees). Raise opts.limits.maxDepth to see them.' });
  eq('nesting wording', [nest.title, nest.limit, /opts|Raise/.test(nest.detail)], ['Deeper nesting not opened', 'depth', false]);
  eq('other titles keep their text, first letter upper', observe({ severity: 'medium', title: 'SHA-1 signature' }).title, 'SHA-1 signature');
  eq('US spelling in titles', observe({ severity: 'medium', title: 'Unrecognised enc' }).title, 'Unrecognized enc');
  eq('usSpelling', usSpelling('Analyse the colour; serialised behaviour was recognised. Cancelled.'), 'Analyze the color; serialized behavior was recognized. Canceled.');
  eq('usSpelling leaves analysis', usSpelling('analysis'), 'analysis');
  eq('strip dev wording', stripDevWording('output is partial. Raise opts.limits to continue.'), 'output is partial.');
  const tn = observeNote('detection stopped by the TIME limit (4000 ms, no size limit was reached); not every format was tried. Raise limits.maxDetectMs to continue.');
  eq('time note', [tn.limit, /maxDetectMs|Raise/.test(tn.text), tn.text.startsWith('Detection stopped at the time limit')], ['time', false, true]);
  const MB = 1024 * 1024;
  const defs = { maxLayerBytes: 64 * MB, maxTotalBytes: 256 * MB, maxRatio: 1000, maxNodes: 2000000, maxDepth: 512, maxDetectMs: 4000 };
  const so = limitOptions('size', null, defs);
  eq('size options', [so.current, so.options.map((o) => o.label)], [1, ['256 MB unpacked', '1 GB unpacked', '4 GB unpacked', '16 GB unpacked']]);
  const up = applyLimit('size', 4, null, defs);
  eq('size x4', [up.maxTotalBytes, up.maxLayerBytes, up.maxRatio, up.maxNodes], [1024 * MB, 256 * MB, 4000, 8000000]);
  eq('size current after apply', limitOptions('size', up, defs).current, 4);
  eq('depth apply', applyLimit('depth', 2048, up, defs), { ...up, maxDepth: 2048 });
  eq('time options current', limitOptions('time', { maxDetectMs: 15000 }, defs).current, 15000);
}

// ---- JWT timeline labels ----------------------------------------------------------------
console.log('timeline labels');
{
  const overlap = (ls, W) => {
    const box = (l) => { const w = l.text.length * 8.1 + 2; const c = l.left * W; const left = l.shift === 0 ? c : l.shift === -100 ? c - w : c - w / 2; return [left, left + w]; };
    for (let i = 0; i < ls.length; i++) for (let j = i + 1; j < ls.length; j++) {
      if (ls[i].row !== ls[j].row) continue;
      const a = box(ls[i]); const b = box(ls[j]);
      if (a[0] < b[1] && b[0] < a[1]) return true;
    }
    return false;
  };
  // iat and nbf 10 s apart, exp 1 h later, now 14 h later (the audit's case)
  const ls = layoutLabels([{ k: 'iat', at: 0.04, text: 'iat' }, { k: 'nbf', at: 0.039, text: 'nbf' }, { k: 'exp', at: 0.105, text: 'exp' }, { k: 'now', at: 0.96, text: 'now' }], 540);
  ok('no overlapping labels', !overlap(ls, 540));
  ok('iat / nbf on different rows', ls.find((l) => l.k === 'iat').row !== ls.find((l) => l.k === 'nbf').row);
  eq('now stays on the first row', ls.find((l) => l.k === 'now').row, 0);
  const edge = layoutLabels([{ k: 'a', at: 0, text: 'iat' }, { k: 'b', at: 1, text: 'now' }], 300);
  eq('edge labels anchored inside', edge.map((l) => l.shift), [0, -100]);
  const many = layoutLabels(Array.from({ length: 6 }, (_, i) => ({ k: `k${i}`, at: 0.5, text: 'exp' })), 300);
  ok('stacked labels never overlap', !overlap(many, 300) && new Set(many.map((l) => l.row)).size === 6);
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exit(1); }
