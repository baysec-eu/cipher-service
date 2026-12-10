// Virtual scrolling past the browser's maximum element height. Above MAXH the
// scroller is compressed: the scrollbar maps linearly onto the full logical
// height, and rows are placed relative to the current scroll position.

const MAXH = 15000000;

export function vscroll(totalPx, viewH, scrollTop) {
  if (totalPx <= MAXH) return { height: totalPx, top: scrollTop, offset: 0, ratio: 1 };
  const ratio = (totalPx - viewH) / (MAXH - viewH);
  const top = scrollTop * ratio;
  return { height: MAXH, top, offset: scrollTop - top, ratio };
}

/** scrollTop that shows logical y at the given fraction of the viewport. */
export function scrollFor(totalPx, viewH, y) {
  if (totalPx <= MAXH) return Math.max(0, y);
  const ratio = (totalPx - viewH) / (MAXH - viewH);
  return Math.max(0, y / ratio);
}
