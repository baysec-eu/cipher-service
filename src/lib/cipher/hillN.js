// Hill cipher for an NxN key matrix (mod 26). Separate from the existing 2x2
// ops. Verified: key "GYBNQKURP" (3x3) enciphers ACT -> POH, CAT -> FIN.
// Includes a known-plaintext solver that recovers the key matrix from a crib.

const A = 65;

function mod(n, m) { return ((n % m) + m) % m; }

// Modular inverse of a mod m (returns -1 if none).
function modInv(a, m) {
  a = mod(a, m);
  for (let x = 1; x < m; x++) if (mod(a * x, m) === 1) return x;
  return -1;
}

function lettersToNums(s) {
  return String(s || '').toUpperCase().replace(/[^A-Z]/g, '').split('').map(c => c.charCodeAt(0) - A);
}
function numsToLetters(nums) { return nums.map(n => String.fromCharCode(mod(n, 26) + A)).join(''); }

// Build an NxN matrix (array of rows) from a key string of N*N letters.
function keyToMatrix(key) {
  const nums = lettersToNums(key);
  const n = Math.round(Math.sqrt(nums.length));
  if (n < 2 || n * n !== nums.length) {
    throw new Error(`Hill key must be a perfect square length (got ${nums.length} letters)`);
  }
  const m = [];
  for (let r = 0; r < n; r++) m.push(nums.slice(r * n, r * n + n));
  return m;
}

// Determinant of an integer matrix, taken mod m, via cofactor expansion.
function detMod(mx, m) {
  const n = mx.length;
  if (n === 1) return mod(mx[0][0], m);
  if (n === 2) return mod(mx[0][0] * mx[1][1] - mx[0][1] * mx[1][0], m);
  let d = 0;
  for (let c = 0; c < n; c++) {
    const minor = mx.slice(1).map(row => row.filter((_, j) => j !== c));
    const sign = c % 2 === 0 ? 1 : -1;
    d += sign * mx[0][c] * detMod(minor, m);
  }
  return mod(d, m);
}

// Cofactor matrix.
function cofactorMatrix(mx, m) {
  const n = mx.length;
  const cof = [];
  for (let i = 0; i < n; i++) {
    cof.push([]);
    for (let j = 0; j < n; j++) {
      const minor = mx.filter((_, r) => r !== i).map(row => row.filter((_, c) => c !== j));
      const sign = (i + j) % 2 === 0 ? 1 : -1;
      cof[i].push(mod(sign * detMod(minor, m), m));
    }
  }
  return cof;
}

function transpose(mx) {
  return mx[0].map((_, c) => mx.map(row => row[c]));
}

// Inverse of an NxN matrix mod m. Throws if not invertible.
function matInvMod(mx, m) {
  const det = detMod(mx, m);
  const di = modInv(det, m);
  if (di < 0) throw new Error(`Hill key matrix not invertible mod ${m} (det=${det}, gcd(det,${m}) != 1)`);
  const adj = transpose(cofactorMatrix(mx, m)); // adjugate = transpose of cofactor
  return adj.map(row => row.map(v => mod(v * di, m)));
}

// Multiply NxN matrix by an N vector, mod m.
function matVec(mx, vec, m) {
  return mx.map(row => mod(row.reduce((s, v, i) => s + v * vec[i], 0), m));
}

function transform(text, mx) {
  const n = mx.length;
  let nums = lettersToNums(text);
  while (nums.length % n !== 0) nums.push(23); // pad with X
  let out = [];
  for (let i = 0; i < nums.length; i += n) {
    out = out.concat(matVec(mx, nums.slice(i, i + n), 26));
  }
  return numsToLetters(out);
}

export function hillNEncode(input, key) {
  const mx = keyToMatrix(key || 'GYBNQKURP');
  return transform(input, mx);
}

export function hillNDecode(input, key) {
  const mx = keyToMatrix(key || 'GYBNQKURP');
  const inv = matInvMod(mx, 26);
  return transform(input, inv);
}

// Known-plaintext solver. Given crib plaintext and its ciphertext and the
// block size n, recover the key matrix K with C = K*P (columns are n-grams).
// K = C * P^-1 mod 26, where P and C are NxN matrices built from the first
// n independent n-grams. Returns the key as letters plus the matrix rows.
export function hillKnownPlaintext(input, cipherCrib, blockSize) {
  const n = parseInt(blockSize) || 2;
  const pNums = lettersToNums(input);
  const cNums = lettersToNums(cipherCrib);
  const need = n * n;
  if (pNums.length < need || cNums.length < need) {
    throw new Error(`Need at least ${need} letters of both known plaintext and ciphertext for a ${n}x${n} key`);
  }
  // Try successive windows of n n-grams until we find an invertible P block.
  const maxGrams = Math.floor(Math.min(pNums.length, cNums.length) / n);
  for (let start = 0; start + n <= maxGrams; start++) {
    // P columns = plaintext n-grams start..start+n-1
    const P = [];
    const C = [];
    for (let r = 0; r < n; r++) { P.push([]); C.push([]); }
    for (let g = 0; g < n; g++) {
      const off = (start + g) * n;
      for (let r = 0; r < n; r++) {
        P[r].push(pNums[off + r]); // row r, column g
        C[r].push(cNums[off + r]);
      }
    }
    let Pinv;
    try { Pinv = matInvMod(P, 26); } catch { continue; }
    // K = C * Pinv (both NxN)
    const Kc = [];
    for (let i = 0; i < n; i++) {
      Kc.push([]);
      for (let j = 0; j < n; j++) {
        let s = 0;
        for (let k = 0; k < n; k++) s += C[i][k] * Pinv[k][j];
        Kc[i].push(mod(s, 26));
      }
    }
    const flat = [].concat(...Kc);
    return `Key: ${numsToLetters(flat)}\nMatrix (rows): ${Kc.map(r => '[' + r.join(' ') + ']').join(' ')}`;
  }
  throw new Error('No invertible plaintext block found in the crib; provide a longer or different crib');
}
