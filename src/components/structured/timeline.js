// JWT lifetime bar: label placement (plain module; tested in tests/shell.test.mjs).

/**
 * Place labels (fraction `at` along the bar) in rows without overlap.
 * Returns [{ ...label, left, row, shift }] where shift is the translateX % that
 * keeps labels at the bar ends inside the bar.
 */
export function layoutLabels(items, barWidth) {
  const W = Math.max(120, barWidth || 360);
  const charPx = 8.1; // JetBrains Mono at 0.84rem
  const rowsEnd = []; // right edge (px) of the last label per row
  return items.slice().sort((a, b) => a.at - b.at).map((it) => {
    const w = it.text.length * charPx + 2;
    const c = Math.min(1, Math.max(0, it.at)) * W;
    let left = c - w / 2;
    let shift = -50;
    if (left < 0) { left = c; shift = 0; }
    else if (left + w > W) { left = c - w; shift = -100; }
    let row = rowsEnd.findIndex((end) => end + 5 <= left);
    if (row < 0) { row = rowsEnd.length; rowsEnd.push(0); }
    rowsEnd[row] = left + w;
    return { ...it, left: Math.min(1, Math.max(0, it.at)), row, shift };
  });
}
