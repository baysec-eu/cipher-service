/**
 * Analyst image viewer for the Steganography Analyze workspace.
 *  - original and result side by side, or overlaid (opacity), or flip between
 *  - zoom: fit / 100 / 200 / 400 / 800 % (+ mouse wheel), nearest-neighbour so
 *    single pixels stay sharp; drag to pan (both panes move together)
 *  - pixel inspector on hover: x, y, RGBA decimal + hex, LSB of every channel
 *  - each pane downloads as PNG
 */

import { useActiveKeydown } from './shared/index.js';
import React, { useEffect, useRef, useState, useCallback } from 'react';
import { Download, Columns, Layers, Repeat } from 'lucide-react';
import { downloadBlob, hex2, Seg } from './StegoShared.jsx';

const ZOOMS = [{ value: 'fit', label: 'Fit' }, { value: 1, label: '100%' }, { value: 2, label: '200%' }, { value: 4, label: '400%' }, { value: 8, label: '800%' }];

// Callback ref: paints the image whenever the canvas mounts (layout switches
// remount canvases) or the image changes.
function useImageCanvas(img) {
  return useCallback((c) => {
    if (!c || !img) return;
    c.width = img.width; c.height = img.height;
    const ctx = c.getContext('2d', { willReadFrequently: true });
    const data = img.data instanceof Uint8ClampedArray ? img.data : new Uint8ClampedArray(img.data.buffer, img.data.byteOffset, img.data.length);
    ctx.putImageData(new ImageData(data, img.width, img.height), 0, 0);
  }, [img]);
}

export function imageToPngBlob(img) {
  return new Promise((resolve) => {
    const c = document.createElement('canvas');
    c.width = img.width; c.height = img.height;
    const data = img.data instanceof Uint8ClampedArray ? img.data : new Uint8ClampedArray(img.data.buffer, img.data.byteOffset, img.data.length);
    c.getContext('2d', { willReadFrequently: true }).putImageData(new ImageData(data, img.width, img.height), 0, 0);
    c.toBlob((b) => resolve(b), 'image/png');
  });
}

function pixelAt(img, x, y) {
  if (!img || x < 0 || y < 0 || x >= img.width || y >= img.height) return null;
  const i = (y * img.width + x) * 4;
  return [img.data[i], img.data[i + 1], img.data[i + 2], img.data[i + 3]];
}

function PixelReadout({ label, px }) {
  if (!px) return null;
  const names = ['R', 'G', 'B', 'A'];
  return (
    <span className="sa-px">
      <span className="sa-px-label">{label}</span>
      <span className="sa-px-swatch" style={{ background: `rgba(${px[0]},${px[1]},${px[2]},${px[3] / 255})` }} />
      {names.map((n, k) => (
        <span key={n} className={`sa-px-ch ch-${n.toLowerCase()}`}>{n} {px[k]} <em>{hex2(px[k])}</em> <b title="least significant bit">{px[k] & 1}</b></span>
      ))}
    </span>
  );
}

/**
 * left / right: { data, width, height } (right optional).
 * leftLabel / rightLabel: pane captions. name: base filename for downloads.
 */
export default function StegoImageViewer({ left, right, leftLabel = 'Original', rightLabel = 'Result', name = 'image', defaultLayout = 'split', describe, aspect: aspectProp = 1, axes, fill = false }) {
  const [layout, setLayout] = useState(defaultLayout); // split | overlay | flip
  const [flipRight, setFlipRight] = useState(true);
  const [opacity, setOpacity] = useState(0.6);
  const [zoom, setZoom] = useState('fit');
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [hover, setHover] = useState(null); // { x, y, pane }
  const [paneSize, setPaneSize] = useState({ w: 600, h: 420 });
  const [sel, setSel] = useState(null); // Shift+drag selection rectangle (pane px)
  // fill: fit stretches time (x) and frequency (y) independently, so long spectrograms keep a readable height.
  const aspect = fill && left ? Math.max(0.02, (paneSize.w / left.width) / (paneSize.h / left.height)) : aspectProp;
  const stageRef = useRef(null);
  const drag = useRef(null);
  const leftCanvas = useImageCanvas(left);
  const rightCanvas = useImageCanvas(right);
  const leftCanvas2 = useImageCanvas(left);   // overlay/flip stage copies
  const rightCanvas2 = useImageCanvas(right);

  const hasRight = !!right;
  const effLayout = hasRight ? layout : 'single';

  // Reset pan when the source changes size.
  useEffect(() => { setPan({ x: 0, y: 0 }); }, [left?.width, left?.height]);

  useEffect(() => {
    const el = stageRef.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => {
      const panes = el.querySelectorAll('.sa-pane');
      const p = panes[0];
      if (p) setPaneSize({ w: p.clientWidth, h: p.clientHeight });
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, [effLayout]);

  const scaleFor = useCallback((img) => {
    if (!img) return 1;
    if (zoom === 'fit') return Math.min(paneSize.w / (img.width * aspect), paneSize.h / img.height) || 1;
    return zoom;
  }, [zoom, paneSize, aspect]);

  const transformFor = (img) => {
    const s = scaleFor(img);
    const sx = s * aspect; // horizontal scale (aspect > 1 stretches, e.g. short spectrograms)
    const tx = (paneSize.w - img.width * sx) / 2 + pan.x;
    const ty = (paneSize.h - img.height * s) / 2 + pan.y;
    return { s, sx, tx, ty };
  };

  const canvasStyle = (img, extra = {}) => {
    if (!img) return { display: 'none' };
    const { s, sx, tx, ty } = transformFor(img);
    return {
      width: img.width, height: img.height,
      transform: `translate(${tx}px, ${ty}px) scale(${sx}, ${s})`,
      imageRendering: s >= 1 ? 'pixelated' : 'auto',
      ...extra,
    };
  };

  // Wheel zoom about the cursor.
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return undefined;
    const onWheel = (e) => {
      const paneEl = e.target.closest('.sa-pane');
      if (!paneEl || !left) return;
      e.preventDefault();
      const img = paneEl.dataset.pane === 'right' && right ? right : left;
      const r = paneEl.getBoundingClientRect();
      const mx = e.clientX - r.left, my = e.clientY - r.top;
      const { s, sx, tx, ty } = transformFor(img);
      const s2 = Math.max(0.02, Math.min(64, s * (e.deltaY < 0 ? 1.25 : 0.8)));
      const sx2 = s2 * aspect;
      const ix = (mx - tx) / sx, iy = (my - ty) / s;
      const tx2 = mx - ix * sx2, ty2 = my - iy * s2;
      setZoom(s2);
      setPan({ x: tx2 - (paneSize.w - img.width * sx2) / 2, y: ty2 - (paneSize.h - img.height * s2) / 2 });
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  });

  // Flip with the F key (when not typing).
  useActiveKeydown((e) => {
    if (e.target && /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
    if ((e.key === 'f' || e.key === 'F') && hasRight && layout === 'flip') { setFlipRight((v) => !v); e.preventDefault(); }
  }, { enabled: hasRight && layout === 'flip' });

  // Drag pans; Shift+drag selects a rectangle and zooms into it.
  const onDown = (e) => {
    if (e.button !== 0) return;
    const r = e.currentTarget.getBoundingClientRect();
    if (e.shiftKey) { setSel({ x0: e.clientX - r.left, y0: e.clientY - r.top, x1: e.clientX - r.left, y1: e.clientY - r.top, pane: e.currentTarget.dataset.pane }); return; }
    drag.current = { x: e.clientX, y: e.clientY, pan: { ...pan } }; e.currentTarget.classList.add('dragging');
  };
  const onUp = (e) => {
    drag.current = null; e.currentTarget.classList.remove('dragging');
    if (sel) {
      const img = sel.pane === 'right' && right ? right : left;
      const w = Math.abs(sel.x1 - sel.x0), h = Math.abs(sel.y1 - sel.y0);
      if (img && w > 4 && h > 4) {
        const { s, sx, tx, ty } = transformFor(img);
        const ix0 = (Math.min(sel.x0, sel.x1) - tx) / sx, iy0 = (Math.min(sel.y0, sel.y1) - ty) / s;
        const iw = w / sx, ih = h / s;
        const s2 = Math.max(0.02, Math.min(64, Math.min(paneSize.w / (iw * aspect), paneSize.h / ih)));
        const sx2 = s2 * aspect;
        const cx = ix0 + iw / 2, cy = iy0 + ih / 2;
        setZoom(s2);
        setPan({ x: paneSize.w / 2 - cx * sx2 - (paneSize.w - img.width * sx2) / 2, y: paneSize.h / 2 - cy * s2 - (paneSize.h - img.height * s2) / 2 });
      }
      setSel(null);
    }
  };
  const onMove = (e, paneName) => {
    if (sel) { const r = e.currentTarget.getBoundingClientRect(); setSel((v) => ({ ...v, x1: e.clientX - r.left, y1: e.clientY - r.top })); }
    if (drag.current) {
      setPan({ x: drag.current.pan.x + (e.clientX - drag.current.x), y: drag.current.pan.y + (e.clientY - drag.current.y) });
    }
    const img = paneName === 'right' ? right : left;
    if (!img) return;
    const r = e.currentTarget.getBoundingClientRect();
    const { s, sx, tx, ty } = transformFor(img);
    const x = Math.floor((e.clientX - r.left - tx) / sx);
    const y = Math.floor((e.clientY - r.top - ty) / s);
    setHover(x >= 0 && y >= 0 && x < img.width && y < img.height ? { x, y, pane: paneName } : null);
  };

  const dl = async (img, suffix) => { const b = await imageToPngBlob(img); downloadBlob(b, `${name}_${suffix}.png`); };
  const zoomLabel = zoom === 'fit' ? `Fit (${Math.round(scaleFor(left) * 100)}%)` : `${Math.round(zoom * 100)}%`;
  const sameDims = left && right && left.width === right.width && left.height === right.height;

  // Axis ticks that follow zoom and pan (axes = { x(col) -> label, y(row) -> label }).
  const ticks = (paneName) => {
    const img = paneName === 'right' && right ? right : left;
    if (!axes || !img) return null;
    const { s, sx, tx, ty } = transformFor(img);
    const x0 = Math.max(0, -tx / sx), x1 = Math.min(img.width, (paneSize.w - tx) / sx);
    const y0 = Math.max(0, -ty / s), y1 = Math.min(img.height, (paneSize.h - ty) / s);
    const nx = Math.max(2, Math.floor(paneSize.w / 140)), ny = Math.max(2, Math.floor(paneSize.h / 70));
    const xs = x1 > x0 ? Array.from({ length: nx + 1 }, (_, i) => x0 + ((x1 - x0) * i) / nx) : [];
    // The bottom y label would collide with the first time label: y labels stop one step above it; the top one sits below the pane caption.
    const ys = y1 > y0 ? Array.from({ length: ny + 1 }, (_, i) => y0 + ((y1 - y0) * i) / ny).slice(1, axes.x ? ny : ny + 1) : [];
    return (
      <>
        {axes.x && xs.map((ix, i) => <span key={`x${i}`} className={`sa-tick x${i === 0 ? ' first' : i === xs.length - 1 ? ' last' : ''}`} style={{ left: Math.max(0, Math.min(paneSize.w, tx + ix * sx)) }}>{axes.x(Math.min(img.width - 1, Math.floor(ix)))}</span>)}
        {axes.y && ys.map((iy, i) => <span key={`y${i}`} className={`sa-tick y${i === 0 ? ' first' : i === ys.length - 1 ? ' last' : ''}`} style={{ top: Math.max(0, Math.min(paneSize.h, ty + iy * s)) }}>{axes.y(Math.min(img.height - 1, Math.floor(iy)))}</span>)}
      </>
    );
  };

  const pane = (paneName, children, caption) => (
    <div className="sa-pane" data-pane={paneName}
      onMouseDown={onDown} onMouseUp={onUp} onMouseLeave={(e) => { onUp(e); setHover(null); }}
      onMouseMove={(e) => onMove(e, paneName)}>
      {children}
      {ticks(paneName)}
      {caption && <div className="sa-pane-caption">{caption}</div>}
      {sel && sel.pane === paneName && <div className="sa-sel" style={{ left: Math.min(sel.x0, sel.x1), top: Math.min(sel.y0, sel.y1), width: Math.abs(sel.x1 - sel.x0), height: Math.abs(sel.y1 - sel.y0) }} />}
    </div>
  );

  const hoverLeft = hover && (hover.pane === 'left' || sameDims) ? pixelAt(left, hover.x, hover.y) : null;
  const hoverRight = hover && right && (hover.pane === 'right' || sameDims) ? pixelAt(right, hover.x, hover.y) : null;

  return (
    <div className="sa-viewer">
      <div className="sa-viewer-bar">
        {hasRight && (
          <Seg small value={layout} onChange={setLayout} options={[
            { value: 'split', label: <><Columns size={13} /> Side by side</>, title: 'Original and result next to each other' },
            { value: 'overlay', label: <><Layers size={13} /> Overlay</>, title: 'Result drawn over the original with adjustable opacity' },
            { value: 'flip', label: <><Repeat size={13} /> Flip</>, title: 'Switch between original and result (key F)' },
          ]} />
        )}
        {hasRight && layout === 'overlay' && (
          <label className="sa-inline">Opacity <input type="range" min="0" max="1" step="0.05" value={opacity} onChange={(e) => setOpacity(parseFloat(e.target.value))} /> {Math.round(opacity * 100)}%</label>
        )}
        {hasRight && layout === 'flip' && (
          <button type="button" className="sa-btn sm" onClick={() => setFlipRight((v) => !v)}>Showing: {flipRight ? rightLabel : leftLabel} (F)</button>
        )}
        <span className="sa-gap" />
        <Seg small value={typeof zoom === 'number' && !ZOOMS.some((z) => z.value === zoom) ? 'custom' : zoom} onChange={(z) => { setZoom(z); setPan({ x: 0, y: 0 }); }} options={ZOOMS} />
        <span className="sa-zoom-label">{zoomLabel}</span>
      </div>

      <div className={`sa-stage layout-${effLayout}`} ref={stageRef}>
        {effLayout === 'single' && pane('left', <canvas ref={leftCanvas} style={canvasStyle(left)} />, leftLabel)}
        {effLayout === 'split' && (
          <>
            {pane('left', <canvas ref={leftCanvas} style={canvasStyle(left)} />, leftLabel)}
            {pane('right', <canvas ref={rightCanvas} style={canvasStyle(right)} />, rightLabel)}
          </>
        )}
        {effLayout === 'overlay' && pane('right', (
          <>
            <canvas ref={leftCanvas2} style={canvasStyle(left)} />
            <canvas ref={rightCanvas2} style={canvasStyle(right, { opacity })} />
          </>
        ), `${leftLabel} + ${rightLabel} at ${Math.round(opacity * 100)}%`)}
        {effLayout === 'flip' && pane(flipRight ? 'right' : 'left', (
          <>
            <canvas ref={leftCanvas2} style={canvasStyle(left, { visibility: flipRight ? 'hidden' : 'visible' })} />
            <canvas ref={rightCanvas2} style={canvasStyle(right, { visibility: flipRight ? 'visible' : 'hidden' })} />
          </>
        ), flipRight ? rightLabel : leftLabel)}
      </div>

      <div className="sa-inspector">
        {hover ? (
          <>
            <span className="sa-px-pos">x {hover.x}, y {hover.y}</span>
            {describe && <span className="sa-px-desc">{describe(hover.x, hover.y, hover.pane)}</span>}
            {!describe && <PixelReadout label={leftLabel} px={hoverLeft} />}
            {!describe && <PixelReadout label={rightLabel} px={hoverRight} />}
          </>
        ) : (
          <span className="sa-muted">
            {left ? `${left.width} x ${left.height}px` : ''}{right ? ` | ${rightLabel}: ${right.width} x ${right.height}px` : ''} - hover for values, drag to pan, wheel or Shift+drag to zoom
          </span>
        )}
        <span className="sa-gap" />
        {left && <button type="button" className="sa-btn sm" onClick={() => dl(left, 'original')}><Download size={13} /> Save {leftLabel} PNG</button>}
        {right && <button type="button" className="sa-btn sm" onClick={() => dl(right, 'result')}><Download size={13} /> Save {rightLabel} PNG</button>}
      </div>
    </div>
  );
}
