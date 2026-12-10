// Number of rails: 1 (or more rails than characters) leaves the text as is;
// 0 or negative is an error (no silent pass-through).
export function railCount(rails, n) {
  const r = parseInt(rails, 10);
  if (!Number.isFinite(r)) return 3;
  if (r < 1) throw new Error(`Rails must be at least 1 (got ${r})`);
  return Math.min(r, Math.max(n, 1));
}

export function railFenceEncode(s, rails = 3) {
  s = String(s ?? '');
  rails = railCount(rails, s.length);
  if (rails < 2 || s.length === 0) return s;

  const fence = Array.from({ length: rails }, () => []);
  let rail = 0;
  let direction = 1;

  for (const char of s) {
    fence[rail].push(char);
    rail += direction;

    if (rail === rails - 1 || rail === 0) {
      direction = -direction;
    }
  }

  return fence.map(r => r.join('')).join('');
}
