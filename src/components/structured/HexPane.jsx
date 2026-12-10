// Virtualised hex view of the decoded bytes. Highlights the selected node's
// byte range; clicking a byte reports its offset so the tree can select the
// node that covers it. Row width adapts to the pane (16, 8 or 4 bytes).
import React, { useEffect, useRef, useState } from 'react';
import { vscroll, scrollFor } from './vscroll.js';

const ROW_H = 20;

export default function HexPane({ bytes, range, onPick, rangeKey }) {
  const ref = useRef(null);
  const [top, setTop] = useState(0);
  const [size, setSize] = useState({ w: 600, h: 400 });

  useEffect(() => {
    const el = ref.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => setSize({ w: el.clientWidth, h: el.clientHeight }));
    ro.observe(el);
    setSize({ w: el.clientWidth, h: el.clientHeight });
    return () => ro.disconnect();
  }, []);

  // ~8.4px per mono char at 0.84rem: offset(9) + 3/byte + 1/byte ascii + gaps
  const per = size.w >= 590 ? 16 : size.w >= 330 ? 8 : 4;
  const rows = Math.ceil(bytes.length / per);

  useEffect(() => {
    if (!range || !ref.current) return;
    const el = ref.current;
    const y = Math.floor(range.offset / per) * ROW_H;
    const v = vscroll(rows * ROW_H, el.clientHeight, el.scrollTop);
    if (y < v.top || y > v.top + el.clientHeight - ROW_H) el.scrollTop = scrollFor(rows * ROW_H, el.clientHeight, y - el.clientHeight / 3);
  }, [rangeKey, range, per]); // eslint-disable-line react-hooks/exhaustive-deps

  const from = range ? range.offset : -1;
  const to = range ? range.offset + Math.max(1, range.length || 0) : -1;
  const vs = vscroll(rows * ROW_H, size.h, top);
  const first = Math.max(0, Math.floor(vs.top / ROW_H) - 4);
  const last = Math.min(rows, Math.ceil((vs.top + size.h) / ROW_H) + 4);
  const lines = [];
  for (let r = first; r < last; r++) {
    const base = r * per;
    const hx = [];
    const as = [];
    for (let k = 0; k < per; k++) {
      const off = base + k;
      if (off >= bytes.length) break;
      const v = bytes[off];
      const on = off >= from && off < to;
      hx.push(<span key={k} data-o={off} className={`${on ? 'on' : ''} ${v === 0 ? 'z' : ''}`}>{v < 16 ? `0${v.toString(16)}` : v.toString(16)}</span>);
      as.push(<span key={k} data-o={off} className={on ? 'on' : ''}>{v >= 0x20 && v < 0x7f ? String.fromCharCode(v) : '.'}</span>);
    }
    lines.push(
      <div key={r} className="sv-hrow" style={{ top: r * ROW_H + vs.offset }}>
        <span className="sv-hoff">{base.toString(16).padStart(8, '0')}</span>
        <span className="sv-hhex" style={{ width: `${per * 3}ch` }}>{hx}</span>
        <span className="sv-hasc">{as}</span>
      </div>,
    );
  }
  const pick = (e) => {
    const o = e.target && e.target.getAttribute && e.target.getAttribute('data-o');
    if (o != null && onPick) onPick(Number(o));
  };
  return (
    <div className="sv-hex" ref={ref} onScroll={(e) => setTop(e.currentTarget.scrollTop)} onClick={pick} tabIndex={0} aria-label="Decoded bytes">
      <div style={{ height: vs.height, position: 'relative' }}>{lines}</div>
    </div>
  );
}
