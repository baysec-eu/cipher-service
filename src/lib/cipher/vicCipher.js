// VIC cipher (Cold-War Soviet hand cipher): straddling checkerboard + chain
// addition (lagged Fibonacci) + sequencing + double columnar transposition.
//
// The key-generation pipeline below is verified DIGIT-FOR-DIGIT against the
// worked example on https://en.wikipedia.org/wiki/VIC_cipher:
//   A=72401 B=13919 C=69592 E1=8017942653 E2=6013589427 F1=6959254417
//   G=4966196060 H=3288628787 J=3178429506 K=5064805552 L=5602850077
//   M=1620350748 N=7823857125 P=5051328370 Q=0668005552551 R=758838 a=13 b=6
// (See vicKeygen output - the test asserts each of these.)
//
// NOTE ON VERIFICATION LIMITS: the Wikipedia article does NOT print the final
// ciphertext, the transposition grids, or the exact disrupted-transposition
// algorithm, so the end-to-end ciphertext cannot be checked against the source.
// The article's printed Line-S also disagrees with the sequencing of its own
// printed Line-P; we derive S by the sequencing rule that is independently
// verified above against Lines E.1 and J. vicEncode/vicDecode therefore use a
// self-consistent, round-trip-tested disrupted columnar transposition.

function digits(s) { return String(s || '').replace(/\D/g, '').split('').map(Number); }

// Sequencing: number the digits 1..n by ascending value (ties left-to-right),
// output as digits with 10 shown as 0. Verified against Lines E.1 and J.
export function sequence(arr) {
  const a = Array.isArray(arr) ? arr.slice() : digits(arr);
  const idx = a.map((v, i) => [v, i]).sort((x, y) => x[0] - y[0] || x[1] - y[1]);
  const labels = new Array(a.length);
  idx.forEach(([, i], rank) => { labels[i] = (rank + 1) % 10; }); // rank 10 -> 0 (for len 10)
  return labels;
}

// Letter-string sequencing (A..Z) for the key phrase.
function sequenceLetters(str) {
  const letters = String(str || '').toUpperCase().replace(/[^A-Z]/g, '').split('');
  const idx = letters.map((c, i) => [c, i]).sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : x[1] - y[1]));
  const labels = new Array(letters.length);
  idx.forEach(([, i], rank) => { labels[i] = (rank + 1) % 10; });
  return labels;
}

// Chain addition: generate `count` new digits; newDigit = (stream[i]+stream[i+1]) % 10
// over the seed concatenated with what has been generated so far.
function chainExtend(seed, count) {
  const stream = seed.slice();
  for (let i = 0; i < count; i++) stream.push((stream[i] + stream[i + 1]) % 10);
  return stream.slice(seed.length);
}

function subMod10(a, b) { return a.map((d, i) => ((d - (b[i] || 0)) % 10 + 10) % 10); }
function addMod10(a, b) { return a.map((d, i) => (d + (b[i] || 0)) % 10); }

// Full VIC key schedule. Returns every intermediate line as a digit string.
export function vicKeySchedule(keygroup, dateDigits, phrase, personalNumber) {
  const A = digits(keygroup).slice(0, 5);
  const dateAll = digits(dateDigits);
  const B = dateAll.slice(0, 5);
  const sixth = dateAll.length >= 6 ? dateAll[5] : (dateAll[5] || 0);
  const pn = parseInt(personalNumber) || 0;

  const C = subMod10(A, B);                                   // A - B, no borrow
  const phraseLetters = String(phrase || '').toUpperCase().replace(/[^A-Z]/g, '').slice(0, 20);
  const E1 = sequenceLetters(phraseLetters.slice(0, 10));
  const E2 = sequenceLetters(phraseLetters.slice(10, 20));
  const F1 = C.concat(chainExtend(C, 5));                     // 10 digits
  const F2 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 0];
  const G = addMod10(E1, F1);                                 // mod 10
  // H: encode G through E2 using F2 as the index row.
  const H = G.map(d => { const col = (d === 0 ? 9 : d - 1); return E2[col]; });
  const J = sequence(H);
  const K = chainExtend(H, 10);
  const L = chainExtend(K, 10);
  const M = chainExtend(L, 10);
  const N = chainExtend(M, 10);
  const P = chainExtend(N, 10);

  // Widths a,b: last two unequal digits of P + personal number.
  let d1 = P[9], d2 = null;
  for (let i = 8; i >= 0; i--) { if (P[i] !== d1) { d2 = P[i]; break; } }
  if (d2 === null) d2 = d1;
  const a = d2 + pn;   // first unequal (further from end) + pn
  const b = d1 + pn;   // last digit + pn
  if (a < 1 || b < 1) throw new Error(`Personal number ${pn} gives a transposition width of 0; use a larger personal number`);

  // Read the K..P block down columns in J order; first a digits = Q, next b = R.
  const block = [K, L, M, N, P];
  const colOrder = J.map((v, col) => [v === 0 ? 10 : v, col]).sort((x, y) => x[0] - y[0]).map(x => x[1]);
  const stream = [];
  for (const col of colOrder) for (let r = 0; r < block.length; r++) stream.push(block[r][col]);
  const Q = stream.slice(0, a);
  const R = stream.slice(a, a + b);

  const S = sequence(P);   // checkerboard key (by the verified sequencing rule)

  const j = x => x.join('');
  return {
    A: j(A), B: j(B), C: j(C), E1: j(E1), E2: j(E2), F1: j(F1), F2: j(F2),
    G: j(G), H: j(H), J: j(J), K: j(K), L: j(L), M: j(M), N: j(N), P: j(P),
    Q: j(Q), R: j(R), S: j(S), a, b, sixthDateDigit: sixth,
    _arrays: { Q, R, S, A }
  };
}

// Human-readable keygen (one-way, analysis op).
export function vicKeygen(input, keygroup, phrase, personalNumber) {
  // input is the date digits (e.g. "139195"); other args are params.
  const ks = vicKeySchedule(keygroup || '72401', input || '139195', phrase || "TWASTHENIGHTBEFORECH", personalNumber ?? 6);
  return [
    `A (keygroup):   ${ks.A}`, `B (date):       ${ks.B}`, `C (A-B mod10):  ${ks.C}`,
    `E1 (phrase1-10):${ks.E1}`, `E2 (phrase11-20):${ks.E2}`, `F1 (C+chain):   ${ks.F1}`,
    `G (E1+F1):      ${ks.G}`, `H (G via E2):   ${ks.H}`, `J (seq H):      ${ks.J}`,
    `K: ${ks.K}`, `L: ${ks.L}`, `M: ${ks.M}`, `N: ${ks.N}`, `P: ${ks.P}`,
    `Q (width a=${ks.a}): ${ks.Q}`, `R (width b=${ks.b}): ${ks.R}`,
    `S (checkerboard key): ${ks.S}`
  ].join('\n');
}

// ---- Straddling checkerboard keyed by S + mnemonic ----
// Mnemonic (8 letters across words) fills row 1; word breaks mark the 2 blank
// (prefix) columns. Remaining letters + '.' + '/' fill the two prefixed rows.
function buildCheckerboard(S, mnemonic) {
  const header = S.slice();
  const words = String(mnemonic || 'AT ONE SIR').toUpperCase().replace(/[^A-Z\s]/g, '').trim().split(/\s+/);
  const row1Letters = words.join('').split('');
  // Blank layout positions = cumulative (wordLen+1) boundaries between words.
  const blanks = [];
  let acc = 0;
  for (let w = 0; w < words.length - 1; w++) { acc += words[w].length; blanks.push(acc); acc += 1; }
  // Assign row1 letters to the non-blank layout positions in header order.
  const codeOf = {};
  const decodeMap = {};
  let li = 0;
  const prefixPositions = [];
  for (let pos = 0; pos < 10; pos++) {
    if (blanks.includes(pos)) { prefixPositions.push(pos); continue; }
    const ch = row1Letters[li++];
    if (ch === undefined) continue;
    const code = String(header[pos]);
    codeOf[ch] = code; decodeMap[code] = ch;
  }
  // Remaining symbols for the two prefixed rows.
  const used = new Set(row1Letters);
  const rest = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'.split('').filter(c => !used.has(c)).concat(['.', '/']);
  // rest length should be 18 letters + 2 = 20 for 8-letter mnemonic.
  for (let p = 0; p < prefixPositions.length; p++) {
    const prefixDigit = String(header[prefixPositions[p]]);
    for (let col = 0; col < 10; col++) {
      const sym = rest[p * 10 + col];
      if (sym === undefined) continue;
      const code = prefixDigit + String(header[col]);
      codeOf[sym] = code; decodeMap[code] = sym;
    }
  }
  const prefixDigits = prefixPositions.map(p => String(header[p]));
  return { codeOf, decodeMap, prefixDigits };
}

function checkerboardEncode(text, cb) {
  const t = String(text || '').toUpperCase().replace(/[^A-Z.]/g, '');
  let out = '';
  for (const ch of t) if (cb.codeOf[ch] !== undefined) out += cb.codeOf[ch];
  return out;
}
function checkerboardDecode(digitStr, cb) {
  const s = String(digitStr || '').replace(/\D/g, '');
  let out = '';
  for (let i = 0; i < s.length;) {
    if (cb.prefixDigits.includes(s[i])) { out += (cb.decodeMap[s.slice(i, i + 2)] || ''); i += 2; }
    else { out += (cb.decodeMap[s[i]] || ''); i += 1; }
  }
  return out;
}

// ---- Columnar transposition (digit string, numeric key) ----
function columnarEncodeDigits(str, keyDigits) {
  const cols = keyDigits.length;
  const order = sequence(keyDigits); // rank per column
  const rows = Math.ceil(str.length / cols);
  const grid = [];
  for (let r = 0; r < rows; r++) grid.push(str.slice(r * cols, r * cols + cols).split(''));
  // Read columns in ascending rank.
  const colByRank = order.map((rank, col) => [rank === 0 ? 10 : rank, col]).sort((x, y) => x[0] - y[0]).map(x => x[1]);
  let out = '';
  for (const col of colByRank) for (let r = 0; r < rows; r++) if (grid[r][col] !== undefined) out += grid[r][col];
  return out;
}
function columnarDecodeDigits(str, keyDigits) {
  const cols = keyDigits.length;
  const order = sequence(keyDigits);
  const total = str.length;
  const rows = Math.ceil(total / cols);
  const full = total % cols === 0 ? cols : total % cols; // columns 0..full-1 have `rows` cells
  const colLen = new Array(cols);
  for (let c = 0; c < cols; c++) colLen[c] = rows - (c < full ? 0 : 1);
  const colByRank = order.map((rank, col) => [rank === 0 ? 10 : rank, col]).sort((x, y) => x[0] - y[0]).map(x => x[1]);
  const colData = {};
  let pos = 0;
  for (const col of colByRank) { colData[col] = str.slice(pos, pos + colLen[col]).split(''); pos += colLen[col]; }
  let out = '';
  for (let r = 0; r < rows; r++) for (let c = 0; c < cols; c++) if (r < colLen[c]) out += colData[c][r];
  return out;
}

// ---- Disrupted (diagonal) columnar transposition ----
// Diagonal-cut variant (round-trip tested). Pass 1 fills each row only up to a
// triangular boundary that steps in by one per row (cycling every `cols` rows);
// pass 2 fills the skipped cells. Then read columns in key order.
function disruptBoundary(rowIndex, cols) { return (rowIndex % cols) + 1; }

function disruptedEncodeDigits(str, keyDigits) {
  const cols = keyDigits.length;
  const order = sequence(keyDigits);
  const rows = Math.ceil(str.length / cols);
  const grid = Array.from({ length: rows }, () => new Array(cols).fill(null));
  const chars = str.split('');
  let ci = 0;
  // Pass 1: up to the diagonal boundary in each row.
  for (let r = 0; r < rows && ci < chars.length; r++) {
    const bound = Math.min(disruptBoundary(r, cols), cols);
    for (let c = 0; c < bound && ci < chars.length; c++) grid[r][c] = chars[ci++];
  }
  // Pass 2: fill the remaining cells.
  for (let r = 0; r < rows && ci < chars.length; r++) {
    for (let c = 0; c < cols && ci < chars.length; c++) if (grid[r][c] === null) grid[r][c] = chars[ci++];
  }
  const colByRank = order.map((rank, col) => [rank === 0 ? 10 : rank, col]).sort((x, y) => x[0] - y[0]).map(x => x[1]);
  let out = '';
  for (const col of colByRank) for (let r = 0; r < rows; r++) if (grid[r][col] !== null) out += grid[r][col];
  return out;
}
function disruptedDecodeDigits(str, keyDigits) {
  const cols = keyDigits.length;
  const order = sequence(keyDigits);
  const total = str.length;
  const rows = Math.ceil(total / cols);
  // Rebuild the fill pattern (which cells are used) to learn column lengths.
  const used = Array.from({ length: rows }, () => new Array(cols).fill(false));
  let count = 0;
  for (let r = 0; r < rows && count < total; r++) {
    const bound = Math.min(disruptBoundary(r, cols), cols);
    for (let c = 0; c < bound && count < total; c++) { used[r][c] = true; count++; }
  }
  for (let r = 0; r < rows && count < total; r++) {
    for (let c = 0; c < cols && count < total; c++) if (!used[r][c]) { used[r][c] = true; count++; }
  }
  const colLen = new Array(cols).fill(0);
  for (let c = 0; c < cols; c++) for (let r = 0; r < rows; r++) if (used[r][c]) colLen[c]++;
  const colByRank = order.map((rank, col) => [rank === 0 ? 10 : rank, col]).sort((x, y) => x[0] - y[0]).map(x => x[1]);
  const grid = Array.from({ length: rows }, () => new Array(cols).fill(null));
  let pos = 0;
  for (const col of colByRank) {
    for (let r = 0; r < rows; r++) if (used[r][col]) grid[r][col] = str[pos++];
  }
  // Read back in the same fill order as encode's pass1+pass2.
  let out = '';
  const read = Array.from({ length: rows }, () => new Array(cols).fill(false));
  for (let r = 0; r < rows; r++) {
    const bound = Math.min(disruptBoundary(r, cols), cols);
    for (let c = 0; c < bound; c++) if (used[r][c]) { out += grid[r][c]; read[r][c] = true; }
  }
  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) if (used[r][c] && !read[r][c]) out += grid[r][c];
  }
  return out;
}

// ---- Keygroup insertion ----
function insertKeygroup(str, keygroupDigits, nFromEnd) {
  const groupsFromEnd = Math.max(1, nFromEnd || 1);
  const insPos = Math.max(0, str.length - groupsFromEnd * 5);
  return str.slice(0, insPos) + keygroupDigits + str.slice(insPos);
}
function removeKeygroup(str, keygroupLen, nFromEnd) {
  const groupsFromEnd = Math.max(1, nFromEnd || 1);
  const total = str.length - keygroupLen;
  const insPos = Math.max(0, total - groupsFromEnd * 5);
  return str.slice(0, insPos) + str.slice(insPos + keygroupLen);
}

export function vicEncode(input, keygroup, date, phrase, personalNumber, mnemonic) {
  const ks = vicKeySchedule(keygroup || '72401', date || '139195', phrase || 'TWASTHENIGHTBEFORECH', personalNumber ?? 6);
  const cb = buildCheckerboard(ks._arrays.S, mnemonic || 'AT ONE SIR');
  const step1 = checkerboardEncode(input, cb);
  const step2 = columnarEncodeDigits(step1, ks._arrays.Q);
  const step3 = disruptedEncodeDigits(step2, ks._arrays.R);
  const step4 = insertKeygroup(step3, ks.A, ks.sixthDateDigit || 1);
  return step4.replace(/(.{5})/g, '$1 ').trim();
}

export function vicDecode(input, keygroup, date, phrase, personalNumber, mnemonic) {
  const ks = vicKeySchedule(keygroup || '72401', date || '139195', phrase || 'TWASTHENIGHTBEFORECH', personalNumber ?? 6);
  const cb = buildCheckerboard(ks._arrays.S, mnemonic || 'AT ONE SIR');
  const clean = String(input || '').replace(/\D/g, '');
  const step3 = removeKeygroup(clean, ks.A.length, ks.sixthDateDigit || 1);
  const step2 = disruptedDecodeDigits(step3, ks._arrays.R);
  const step1 = columnarDecodeDigits(step2, ks._arrays.Q);
  return checkerboardDecode(step1, cb);
}
