// Canonical text rendering with light syntax colouring. Virtualised by line;
// only the visible lines are tokenised.
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { vscroll } from './vscroll.js';

const ROW_H = 20;
const LINE_MAX = 4000;

const RULES = {
  json: /("(?:[^"\\]|\\.)*")(\s*:)?|(-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b)|\b(true|false|null)\b|([{}[\],])/g,
  xml: /(<!--.*?-->)|(<\/?[\w:.-]+)|([\w:.-]+)(=)("[^"]*"|'[^']*')|(\/?>)|(&\w+;)/g,
  kv: /^(\s*[#;].*)$|^(\s*\[[^\]]+\])|^(\s*[^=:\s][^=:]*?)(\s*[=:])|(-?\b\d+(?:\.\d+)?\b)|("(?:[^"\\]|\\.)*")/g,
};

function modeFor(format, text) {
  const f = String(format || '').toLowerCase();
  if (/xml|html|svg|saml|plist/.test(f)) return 'xml';
  if (/json|jwt|jws|jwk|cbor|msgpack|bson|toml|yaml/.test(f)) return 'json';
  if (/ini|http|query|cookie|form|mime|header|url|csv/.test(f)) return 'kv';
  const t = (text || '').trimStart();
  if (t.startsWith('<')) return 'xml';
  if (t.startsWith('{') || t.startsWith('[')) return 'json';
  return 'kv';
}

function tokenize(line, mode) {
  const re = RULES[mode];
  if (!re) return line;
  re.lastIndex = 0;
  const out = [];
  let last = 0;
  let m;
  let guard = 0;
  while ((m = re.exec(line)) && guard++ < 2000) {
    if (m.index > last) out.push(line.slice(last, m.index));
    if (mode === 'json') {
      if (m[1]) { out.push(<span key={m.index} className={m[2] ? 'tk-key' : 'tk-str'}>{m[1]}</span>); if (m[2]) out.push(m[2]); }
      else if (m[3]) out.push(<span key={m.index} className="tk-num">{m[3]}</span>);
      else if (m[4]) out.push(<span key={m.index} className="tk-kw">{m[4]}</span>);
      else out.push(<span key={m.index} className="tk-punc">{m[5]}</span>);
    } else if (mode === 'xml') {
      if (m[1]) out.push(<span key={m.index} className="tk-com">{m[1]}</span>);
      else if (m[2]) out.push(<span key={m.index} className="tk-tag">{m[2]}</span>);
      else if (m[3]) { out.push(<span key={m.index} className="tk-key">{m[3]}</span>); out.push(m[4]); out.push(<span key={`${m.index}v`} className="tk-str">{m[5]}</span>); }
      else if (m[6]) out.push(<span key={m.index} className="tk-tag">{m[6]}</span>);
      else out.push(<span key={m.index} className="tk-kw">{m[7]}</span>);
    } else {
      if (m[1]) out.push(<span key={m.index} className="tk-com">{m[1]}</span>);
      else if (m[2]) out.push(<span key={m.index} className="tk-tag">{m[2]}</span>);
      else if (m[3]) { out.push(<span key={m.index} className="tk-key">{m[3]}</span>); out.push(m[4]); }
      else if (m[5]) out.push(<span key={m.index} className="tk-num">{m[5]}</span>);
      else out.push(<span key={m.index} className="tk-str">{m[6]}</span>);
    }
    last = re.lastIndex;
    if (m[0].length === 0) re.lastIndex++;
  }
  if (last < line.length) out.push(line.slice(last));
  return out;
}

export default function TextPane({ text, format }) {
  const ref = useRef(null);
  const [top, setTop] = useState(0);
  const [h, setH] = useState(400);
  // line start offsets, built in slices so a huge text never blocks the page
  const [index, setIndex] = useState({ text: null, starts: new Int32Array([0]), count: 1, width: 0, done: true });
  useEffect(() => {
    const t = text || '';
    let live = true;
    let cap = 1 << 16;
    let starts = new Int32Array(cap);
    let count = 1;
    let width = 0;
    let pos = 0;
    const step = () => {
      if (!live) return;
      const stop = Math.min(t.length, pos + 4000000);
      while (pos < stop) {
        const nl = t.indexOf('\n', pos);
        const end = nl < 0 || nl >= t.length ? t.length : nl;
        if (end - starts[count - 1] > width) width = end - starts[count - 1];
        if (nl < 0) { pos = t.length; break; }
        if (count === cap) { cap *= 2; const n = new Int32Array(cap); n.set(starts); starts = n; }
        starts[count++] = nl + 1;
        pos = nl + 1;
      }
      const done = pos >= t.length;
      setIndex({ text: t, starts, count, width: Math.min(width, LINE_MAX + 16), done });
      if (!done) setTimeout(step, 0);
    };
    step();
    return () => { live = false; };
  }, [text]);
  const lineCount = index.text === (text || '') ? index.count : 1;
  const lineAt = (i) => {
    const t = index.text || '';
    const a = index.starts[i];
    const b = i + 1 < index.count ? index.starts[i + 1] - 1 : t.length;
    return t.slice(a, Math.max(a, b));
  };
  const lines = { length: lineCount };
  const width = index.width;
  const mode = useMemo(() => modeFor(format, text), [format, text]);
  useEffect(() => {
    const el = ref.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => setH(el.clientHeight));
    ro.observe(el);
    setH(el.clientHeight);
    return () => ro.disconnect();
  }, []);
  useEffect(() => { if (ref.current) { ref.current.scrollTop = 0; setTop(0); } }, [text]);
  const gutter = String(lines.length).length;
  const vs = vscroll(lines.length * ROW_H, h, top);
  const first = Math.max(0, Math.floor(vs.top / ROW_H) - 6);
  const last = Math.min(lines.length, Math.ceil((vs.top + h) / ROW_H) + 6);
  const out = [];
  for (let i = first; i < last; i++) {
    const raw = lineAt(i);
    const cut = raw.length > LINE_MAX;
    const l = cut ? raw.slice(0, LINE_MAX) : raw;
    out.push(
      <div key={i} className="sv-tline" style={{ top: i * ROW_H + vs.offset }}>
        <span className="sv-tno" style={{ width: `${gutter + 1}ch` }}>{i + 1}</span>
        <span className="sv-tcode">{tokenize(l, mode)}{cut && <span className="sv-more">{`+${(raw.length - LINE_MAX).toLocaleString()} chars (full text in Copy / Save)`}</span>}</span>
      </div>,
    );
  }
  return (
    <div className="sv-text" ref={ref} onScroll={(e) => setTop(e.currentTarget.scrollTop)} tabIndex={0} aria-label="Canonical text">
      <div style={{ height: vs.height, position: 'relative', width: `calc(${width + gutter + 4}ch + 1rem)`, minWidth: '100%' }}>{out}</div>
    </div>
  );
}
