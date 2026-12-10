import { railCount } from './railFenceEncode.js';

export function railFenceDecode(s, rails = 3) {
  s = String(s ?? '');
  const n = s.length;
  rails = railCount(rails, n);
  if (rails < 2 || n === 0) return s;

  // Reproduce the exact zigzag rail pattern used by the encoder.
  const pattern = new Array(n);
  const counts = new Array(rails).fill(0);
  let rail = 0;
  let direction = 1;
  for (let i = 0; i < n; i++) {
    pattern[i] = rail;
    counts[rail]++;
    rail += direction;
    if (rail === rails - 1 || rail === 0) {
      direction = -direction;
    }
  }

  // The ciphertext is laid out rail by rail: rail r starts at the sum of the
  // lengths of the rails above it. Walk the pattern and take the next
  // character of each rail in turn (O(n)).
  const next = new Array(rails);
  let start = 0;
  for (let r = 0; r < rails; r++) { next[r] = start; start += counts[r]; }
  const result = new Array(n);
  for (let i = 0; i < n; i++) result[i] = s[next[pattern[i]]++];

  return result.join('');
}
