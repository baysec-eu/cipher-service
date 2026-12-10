// Piet: detection (colour set, codel size), interpreter (full instruction set, DP/CC rules,
// white sliding with loop detection, 8-attempt termination), trace log, and a small linear
// assembler used to build test programs.

import { toRGBA } from './imageDecode.js';

// colour index: hue 0..5 (red yellow green cyan blue magenta), lightness 0..2 (light normal dark)
const HEX = [
  ['ffc0c0', 'ffffc0', 'c0ffc0', 'c0ffff', 'c0c0ff', 'ffc0ff'],
  ['ff0000', 'ffff00', '00ff00', '00ffff', '0000ff', 'ff00ff'],
  ['c00000', 'c0c000', '00c000', '00c0c0', '0000c0', 'c000c0'],
];
export const WHITE = 18, BLACK = 19;
const COLOR_OF = new Map();
HEX.forEach((row, l) => row.forEach((h, hue) => COLOR_OF.set(parseInt(h, 16), l * 6 + hue)));
COLOR_OF.set(0xffffff, WHITE); COLOR_OF.set(0x000000, BLACK);
const NAMES = ['lR', 'lY', 'lG', 'lC', 'lB', 'lM', 'nR', 'nY', 'nG', 'nC', 'nB', 'nM', 'dR', 'dY', 'dG', 'dC', 'dB', 'dM', 'WT', 'BK'];
export const COMMANDS = [
  ['none', 'push', 'pop'], ['add', 'subtract', 'multiply'], ['divide', 'mod', 'not'],
  ['greater', 'pointer', 'switch'], ['duplicate', 'roll', 'in(number)'], ['in(char)', 'out(number)', 'out(char)'],
];
export function pietColourHex(c) { return c === WHITE ? 'ffffff' : c === BLACK ? '000000' : HEX[Math.floor(c / 6)][c % 6]; }

function gcd(a, b) { while (b) [a, b] = [b, a % b]; return a; }

/** Classify pixels and estimate codel size. Returns { pietFraction, distinct, codelSize, unknown, grid... }. */
export function pietAnalyse(img, opts = {}) {
  const rgba = toRGBA(img);
  const W = img.width, H = img.height;
  const cls = new Uint8Array(W * H);
  let piet = 0, unknown = 0;
  const used = new Set();
  const unk = opts.unknown === 'black' ? BLACK : WHITE;
  for (let i = 0; i < W * H; i++) {
    const v = (rgba[i * 4] << 16) | (rgba[i * 4 + 1] << 8) | rgba[i * 4 + 2];
    const c = COLOR_OF.get(v);
    if (c === undefined) { cls[i] = unk; unknown++; } else { cls[i] = c; piet++; used.add(c); }
  }
  let cs = 0;
  if (opts.codelSize > 0) cs = opts.codelSize;
  else {
    for (let y = 0; y < H; y++) { let run = 1; for (let x = 1; x <= W; x++) { if (x < W && cls[y * W + x] === cls[y * W + x - 1]) run++; else { cs = gcd(cs, run); run = 1; } } }
    for (let x = 0; x < W; x++) { let run = 1; for (let y = 1; y <= H; y++) { if (y < H && cls[y * W + x] === cls[(y - 1) * W + x]) run++; else { cs = gcd(cs, run); run = 1; } } }
    if (!cs) cs = 1;
  }
  const gw = Math.floor(W / cs), gh = Math.floor(H / cs);
  const grid = new Uint8Array(gw * gh);
  for (let y = 0; y < gh; y++) for (let x = 0; x < gw; x++) grid[y * gw + x] = cls[y * cs * W + x * cs];
  const colours = [...used].filter((c) => c < 18).length;
  return { width: W, height: H, codelSize: cs, gridWidth: gw, gridHeight: gh, grid, pietFraction: piet / (W * H), unknownPixels: unknown, coloursUsed: colours, likelyPiet: piet / (W * H) > 0.97 && colours >= 3 };
}

const DX = [1, 0, -1, 0], DY = [0, 1, 0, -1]; // DP: right down left up
const DPN = ['r', 'd', 'l', 'u'];

/**
 * Run a Piet program. opts: { input (string), maxSteps (default 100000), trace (bool), unknown 'white'|'black', codelSize, arithmetic 'spec'|'c' }.
 * Returns { output, steps, terminated:'normal'|'step limit'|'white loop', stack, trace[] }.
 */
export function pietRun(img, opts = {}) {
  const a = pietAnalyse(img, opts);
  const { grid, gridWidth: W, gridHeight: H } = a;
  const maxSteps = opts.maxSteps == null ? 100000 : opts.maxSteps;
  const input = Array.from(String(opts.input ?? ''));
  let ip = 0;
  const cMode = opts.arithmetic === 'c'; // 'spec': mod takes the divisor's sign, floor division; 'c': truncation as the C reference interpreter
  const trace = opts.trace ? [] : null;
  const at = (x, y) => (x < 0 || y < 0 || x >= W || y >= H ? BLACK : grid[y * W + x]);
  // block cache
  const blockId = new Int32Array(W * H).fill(-1);
  const blocks = [];
  const getBlock = (x, y) => {
    const k = y * W + x;
    if (blockId[k] >= 0) return blocks[blockId[k]];
    const c = grid[k];
    const id = blocks.length;
    const cells = [];
    const st = [k]; blockId[k] = id;
    while (st.length) {
      const p = st.pop(); cells.push(p);
      const px = p % W, py = (p / W) | 0;
      for (let d = 0; d < 4; d++) { const nx = px + DX[d], ny = py + DY[d]; if (nx >= 0 && ny >= 0 && nx < W && ny < H) { const q = ny * W + nx; if (blockId[q] < 0 && grid[q] === c) { blockId[q] = id; st.push(q); } } }
    }
    const b = { colour: c, size: cells.length, cells, exits: {} };
    blocks.push(b);
    return b;
  };
  const exitOf = (b, dp, cc) => {
    const key = dp * 2 + cc;
    if (b.exits[key]) return b.exits[key];
    // furthest edge in DP direction, then furthest in CC direction (CC left = DP rotated counterclockwise)
    let best = null;
    const ccDir = cc === 0 ? (dp + 3) % 4 : (dp + 1) % 4;
    for (const p of b.cells) {
      const x = p % W, y = (p / W) | 0;
      const pr = x * DX[dp] + y * DY[dp], sec = x * DX[ccDir] + y * DY[ccDir];
      if (!best || pr > best.pr || (pr === best.pr && sec > best.sec)) best = { x, y, pr, sec };
    }
    return (b.exits[key] = best);
  };
  let x = 0, y = 0, dp = 0, cc = 0;
  const stack = [];
  let out = '';
  let steps = 0;
  let terminated = 'normal';
  if (at(0, 0) === BLACK) return { ...a, output: '', steps: 0, terminated: 'start codel is black', stack, trace };
  const exec = (cmd, size) => {
    const pop = () => stack.pop();
    const need = (n) => stack.length >= n;
    switch (cmd) {
      case 'push': stack.push(size); break;
      case 'pop': if (need(1)) pop(); break;
      case 'add': if (need(2)) { const b = pop(), c = pop(); stack.push(c + b); } break;
      case 'subtract': if (need(2)) { const b = pop(), c = pop(); stack.push(c - b); } break;
      case 'multiply': if (need(2)) { const b = pop(), c = pop(); stack.push(c * b); } break;
      case 'divide': if (need(2) && stack[stack.length - 1] !== 0) { const b = pop(), c = pop(); stack.push(cMode ? Math.trunc(c / b) : Math.floor(c / b)); } break;
      case 'mod': if (need(2) && stack[stack.length - 1] !== 0) { const b = pop(), c = pop(); stack.push(cMode ? c % b : ((c % b) + b) % b); } break;
      case 'not': if (need(1)) stack.push(pop() === 0 ? 1 : 0); break;
      case 'greater': if (need(2)) { const b = pop(), c = pop(); stack.push(c > b ? 1 : 0); } break;
      case 'pointer': if (need(1)) { const n = pop(); dp = (((dp + n) % 4) + 4) % 4; } break;
      case 'switch': if (need(1)) { const n = pop(); if (Math.abs(n) % 2) cc ^= 1; } break;
      case 'duplicate': if (need(1)) stack.push(stack[stack.length - 1]); break;
      case 'roll': if (need(2)) {
        const n = stack[stack.length - 1], d = stack[stack.length - 2];
        if (d >= 0 && stack.length - 2 >= d) { pop(); pop(); if (d > 0) { const r = ((n % d) + d) % d; for (let i = 0; i < r; i++) { const t = stack.pop(); stack.splice(stack.length - d + 1, 0, t); } } }
      } break;
      case 'in(number)': {
        while (ip < input.length && /\s/.test(input[ip])) ip++;
        let s = ''; if (input[ip] === '-' || input[ip] === '+') s += input[ip++];
        while (ip < input.length && /\d/.test(input[ip])) s += input[ip++];
        if (/\d/.test(s)) stack.push(parseInt(s, 10));
      } break;
      case 'in(char)': if (ip < input.length) stack.push(input[ip++].codePointAt(0)); break;
      case 'out(number)': if (need(1)) out += String(pop()); break;
      case 'out(char)': if (need(1)) { const v = pop(); out += v >= 0 && v <= 0x10ffff ? String.fromCodePoint(v) : '?'; } break;
      default: break;
    }
  };
  for (;;) {
    if (steps >= maxSteps) { terminated = 'step limit'; break; }
    const cur = at(x, y);
    if (cur === WHITE) {
      // slide through white
      const seen = new Set();
      let moved = false;
      for (;;) {
        const k = (y * W + x) * 8 + dp * 2 + cc;
        if (seen.has(k)) { terminated = 'white loop (no exit)'; break; }
        seen.add(k);
        const nx = x + DX[dp], ny = y + DY[dp];
        const n = at(nx, ny);
        if (n === BLACK) { cc ^= 1; dp = (dp + 1) % 4; continue; }
        x = nx; y = ny;
        if (n !== WHITE) { moved = true; break; }
      }
      if (!moved) break;
      steps++;
      if (trace) trace.push(`step ${steps - 1}: white slide to (${x},${y})/${DPN[dp]},${cc ? 'r' : 'l'} ${NAMES[at(x, y)]}`);
      continue;
    }
    const b = getBlock(x, y);
    let moved = false;
    for (let attempt = 0; attempt < 8; attempt++) {
      const e = exitOf(b, dp, cc);
      const nx = e.x + DX[dp], ny = e.y + DY[dp];
      const n = at(nx, ny);
      if (n !== BLACK) {
        let cmd = 'none';
        if (n !== WHITE) {
          const dh = ((n % 6) - (cur % 6) + 6) % 6, dl = (Math.floor(n / 6) - Math.floor(cur / 6) + 3) % 3;
          cmd = COMMANDS[dh][dl];
        }
        const from = `${x},${y}/${DPN[dp]},${cc ? 'r' : 'l'} ${NAMES[cur]}`;
        x = nx; y = ny;
        if (n !== WHITE) exec(cmd, b.size);
        if (trace) trace.push(`step ${steps}: (${from} -> ${x},${y}/${DPN[dp]},${cc ? 'r' : 'l'} ${NAMES[n]}) ${n === WHITE ? 'into white' : cmd + (cmd === 'push' ? ' ' + b.size : '')}  stack [${stack.slice().reverse().join(' ')}]`);
        moved = true;
        break;
      }
      if (attempt % 2 === 0) cc ^= 1; else dp = (dp + 1) % 4;
    }
    if (!moved) { terminated = 'normal'; break; }
    if (terminated !== 'normal') break;
    steps++;
  }
  return { ...a, grid: undefined, output: out, steps, terminated, stack, trace };
}

/**
 * Linear assembler: ops like ['push 72', 'out(char)', 'push 6', 'push 7', 'multiply', 'out(number)'].
 * Layout: row 0 black, blocks on rows 1..h, exit codel of each block at row 1, start block = 2 codels at (0,0),(0,1),
 * final 3-codel vertical trap. Returns RGBA image object { width, height, rgba }.
 */
export function pietAssemble(ops, codel = 1) {
  const cols = []; // each column: array of colour per row (rows 0..maxH)
  const lookup = {};
  COMMANDS.forEach((row, dh) => row.forEach((c, dl) => { lookup[c] = [dh, dl]; }));
  let cur = 6; // normal red
  const hgt = 8;
  // start block: two codels at (0,0) and (0,1)
  const pushCol = (spec) => cols.push(spec);
  const blocksPlan = [];
  for (const op of ops) { const [name, arg] = op.split(' '); blocksPlan.push({ name, arg: arg != null ? +arg : null }); }
  // block i is the block left by command i; its size matters only for push
  const sizes = blocksPlan.map((p) => (p.name === 'push' ? p.arg : 1));
  const colours = [cur];
  for (const p of blocksPlan) { const [dh, dl] = lookup[p.name]; const h = cur % 6, l = Math.floor(cur / 6); cur = ((l + dl) % 3) * 6 + ((h + dh) % 6); colours.push(cur); }
  // first block is the start block: if the first command is push, the start block needs that size
  const layoutBlock = (colour, size, first) => {
    let left = size;
    if (first) { pushCol({ 0: colour, 1: colour }); left -= 2; if (left <= 0) return; }
    left -= 1; // final single codel at row 1 (the exit codel)
    while (left > 0) { const n = Math.min(hgt, left); const c = {}; for (let r = 0; r < n; r++) c[1 + r] = colour; pushCol(c); left -= n; }
    pushCol({ 1: colour });
  };
  const startSize = sizes[0] >= 2 ? sizes[0] : 2;
  layoutBlock(colours[0], startSize, true);
  if (sizes[0] < 2 && blocksPlan[0] && blocksPlan[0].name === 'push') throw new Error('first push must be >= 2');
  for (let i = 1; i < colours.length; i++) {
    const size = i < sizes.length ? sizes[i] : 1;
    if (i === colours.length - 1) { pushCol({ 0: colours[i], 1: colours[i], 2: colours[i] }); break; }
    layoutBlock(colours[i], size, false);
  }
  const Wc = cols.length, Hc = hgt + 2;
  const W = Wc * codel, H = Hc * codel;
  const rgba = new Uint8Array(W * H * 4);
  for (let cx = 0; cx < Wc; cx++) for (let cy = 0; cy < Hc; cy++) {
    const c = cols[cx][cy] ?? BLACK;
    const hex = parseInt(pietColourHex(c), 16);
    for (let dy = 0; dy < codel; dy++) for (let dx = 0; dx < codel; dx++) { const o = ((cy * codel + dy) * W + cx * codel + dx) * 4; rgba[o] = hex >> 16; rgba[o + 1] = (hex >> 8) & 255; rgba[o + 2] = hex & 255; rgba[o + 3] = 255; }
  }
  return { width: W, height: H, rgba, colorType: 'rgba', bitDepth: 8, nChannels: 4, samples: rgba };
}
