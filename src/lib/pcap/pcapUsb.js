import { trimEndWhitespace } from '../util/trimEnd.js';
// USB capture summaries and HID boot-protocol keyboard/mouse decoding.

const KEYS = {
  0x1e: ['1', '!'], 0x1f: ['2', '@'], 0x20: ['3', '#'], 0x21: ['4', '$'], 0x22: ['5', '%'], 0x23: ['6', '^'], 0x24: ['7', '&'], 0x25: ['8', '*'], 0x26: ['9', '('], 0x27: ['0', ')'],
  0x2c: [' ', ' '], 0x2d: ['-', '_'], 0x2e: ['=', '+'], 0x2f: ['[', '{'], 0x30: [']', '}'], 0x31: ['\\', '|'], 0x32: ['#', '~'], 0x33: [';', ':'], 0x34: ["'", '"'], 0x35: ['`', '~'],
  0x36: [',', '<'], 0x37: ['.', '>'], 0x38: ['/', '?'], 0x54: ['/', '/'], 0x55: ['*', '*'], 0x56: ['-', '-'], 0x57: ['+', '+'], 0x63: ['.', '.'], 0x64: ['\\', '|'],
};
for (let i = 0; i < 26; i++) KEYS[0x04 + i] = [String.fromCharCode(97 + i), String.fromCharCode(65 + i)];
for (let i = 0; i < 9; i++) KEYS[0x59 + i] = [String(i + 1), String(i + 1)];
KEYS[0x62] = ['0', '0'];
const SPECIAL = { 0x28: 'ENTER', 0x58: 'ENTER', 0x29: 'ESC', 0x2a: 'BKSP', 0x2b: 'TAB', 0x39: 'CAPSLOCK', 0x4f: 'RIGHT', 0x50: 'LEFT', 0x51: 'DOWN', 0x52: 'UP', 0x4c: 'DEL', 0x4a: 'HOME', 0x4d: 'END', 0x4b: 'PGUP', 0x4e: 'PGDN', 0x49: 'INS', 0x46: 'PRTSC', 0x47: 'SCROLLLOCK', 0x48: 'PAUSE', 0x53: 'NUMLOCK', 0x65: 'MENU' };
for (let i = 0; i < 12; i++) SPECIAL[0x3a + i] = `F${i + 1}`;

export function describeDescriptor(data) {
  if (data.length >= 18 && data[0] === 18 && data[1] === 1) {
    return { kind: 'device', usb: `${data[3]}.${data[2].toString(16).padStart(2, '0')}`, cls: data[4], vendor: (data[8] | (data[9] << 8)).toString(16).padStart(4, '0'), product: (data[10] | (data[11] << 8)).toString(16).padStart(4, '0') };
  }
  if (data.length >= 9 && data[0] === 9 && data[1] === 2) {
    const ifaces = [];
    let o = 0;
    while (o + 2 <= data.length) {
      const l = data[o], t = data[o + 1];
      if (l < 2) break;
      if (t === 4 && o + 9 <= data.length) ifaces.push({ number: data[o + 2], cls: data[o + 5], subclass: data[o + 6], protocol: data[o + 7] });
      o += l;
    }
    return { kind: 'configuration', interfaces: ifaces };
  }
  return null;
}

// events: [{frame, ts, bus, device, endpoint, data}] (interrupt IN completions)
// devHints: Map("bus.device") -> 'keyboard'|'mouse'
export function classifyHidEndpoints(events, devHints) {
  const groups = new Map();
  for (const e of events) {
    const k = `${e.bus}.${e.device}.${e.endpoint}`;
    let g = groups.get(k);
    if (!g) { g = { key: k, bus: e.bus, device: e.device, endpoint: e.endpoint, events: [], lens: {} }; groups.set(k, g); }
    g.events.push(e);
    g.lens[e.data.length] = (g.lens[e.data.length] || 0) + 1;
  }
  for (const g of groups.values()) {
    const hint = devHints.get(`${g.bus}.${g.device}`);
    const n = g.events.length;
    const kbdLike = g.events.filter((e) => isKeyboardReport(e.data)).length;
    if (hint === 'keyboard' || (hint !== 'mouse' && kbdLike >= n * 0.9 && n > 0 && g.events.some((e) => keysOf(e.data).length))) g.kind = 'keyboard';
    else if (hint === 'mouse' || g.events.every((e) => e.data.length >= 3 && e.data.length <= 8)) g.kind = 'mouse';
    else g.kind = 'unknown';
  }
  return [...groups.values()];
}

function normaliseKbd(d) {
  if (d.length === 9 && d[0] >= 1 && d[0] <= 8 && d[2] === 0) return d.subarray(1);
  return d;
}
function isKeyboardReport(d0) {
  const d = normaliseKbd(d0);
  if (d.length !== 8 || d[1] !== 0) return false;
  for (let i = 2; i < 8; i++) if (d[i] > 0xe7) return false;
  return true;
}
function keysOf(d0) {
  const d = normaliseKbd(d0);
  const out = [];
  for (let i = 2; i < Math.min(8, d.length); i++) if (d[i] > 3) out.push(d[i]);
  return out;
}

export function decodeKeyboard(g) {
  let prev = [];
  let caps = false;
  const strokes = [];
  for (const e of g.events) {
    const d = normaliseKbd(e.data);
    if (d.length < 3) continue;
    if (d[2] === 1 && d[3] === 1) continue; // rollover error
    const mod = d[0];
    const shift = (mod & 0x22) !== 0;
    const ctrl = (mod & 0x11) !== 0, alt = (mod & 0x44) !== 0, gui = (mod & 0x88) !== 0;
    const cur = keysOf(d);
    for (const k of cur) {
      if (prev.includes(k)) continue;
      let ch = null, name = null;
      if (KEYS[k]) {
        const isLetter = k >= 0x04 && k <= 0x1d;
        ch = KEYS[k][(isLetter ? shift !== caps : shift) ? 1 : 0];
      } else if (SPECIAL[k]) name = SPECIAL[k];
      else name = `0x${k.toString(16)}`;
      if (k === 0x39) caps = !caps;
      const combo = (ctrl || alt || gui) && ch ? `${ctrl ? 'CTRL+' : ''}${alt ? 'ALT+' : ''}${gui ? 'GUI+' : ''}${ch.toUpperCase()}` : null;
      strokes.push({ frame: e.frame, ts: e.ts, code: k, ch: combo ? null : ch, name: combo || name, modifiers: mod });
    }
    prev = cur;
  }
  // renderings
  let keys = '';
  const typed = [''];
  let line = 0, col = 0;
  for (const s of strokes) {
    if (s.ch !== null) {
      keys += s.ch;
      const L = typed[line];
      typed[line] = L.slice(0, col) + s.ch + L.slice(col);
      col++;
    } else {
      keys += s.name === 'ENTER' ? '\n' : `<${s.name}>`;
      if (s.name === 'ENTER') { typed.splice(line + 1, 0, typed[line].slice(col)); typed[line] = typed[line].slice(0, col); line++; col = 0; }
      else if (s.name === 'BKSP') { if (col > 0) { typed[line] = typed[line].slice(0, col - 1) + typed[line].slice(col); col--; } }
      else if (s.name === 'DEL') typed[line] = typed[line].slice(0, col) + typed[line].slice(col + 1);
      else if (s.name === 'LEFT') col = Math.max(0, col - 1);
      else if (s.name === 'RIGHT') col = Math.min(typed[line].length, col + 1);
      else if (s.name === 'HOME') col = 0;
      else if (s.name === 'END') col = typed[line].length;
      else if (s.name === 'UP') { if (line > 0) { line--; col = Math.min(col, typed[line].length); } }
      else if (s.name === 'DOWN') { if (line < typed.length - 1) { line++; col = Math.min(col, typed[line].length); } }
      else if (s.name === 'TAB') { typed[line] = typed[line].slice(0, col) + '\t' + typed[line].slice(col); col++; }
    }
  }
  return { strokes, keys, typed: typed.join('\n') };
}

export function decodeMouse(g, width = 100) {
  let x = 0, y = 0;
  const pts = [];
  const clicks = [];
  let prevBtn = 0;
  for (const e of g.events) {
    const d = e.data;
    if (d.length < 3) continue;
    const btn = d[0];
    const dx = d[1] > 127 ? d[1] - 256 : d[1];
    const dy = d[2] > 127 ? d[2] - 256 : d[2];
    x += dx; y += dy;
    pts.push({ x, y, btn, frame: e.frame });
    if ((btn & 1) && !(prevBtn & 1)) clicks.push({ frame: e.frame, x, y, button: 'left' });
    if ((btn & 2) && !(prevBtn & 2)) clicks.push({ frame: e.frame, x, y, button: 'right' });
    if ((btn & 4) && !(prevBtn & 4)) clicks.push({ frame: e.frame, x, y, button: 'middle' });
    prevBtn = btn;
  }
  const drawn = pts.filter((p) => p.btn & 1);
  let canvas = '';
  if (drawn.length) {
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (const p of drawn) { if (p.x < minX) minX = p.x; if (p.x > maxX) maxX = p.x; if (p.y < minY) minY = p.y; if (p.y > maxY) maxY = p.y; }
    const w = Math.max(10, Math.min(400, width | 0 || 100));
    const sx = (maxX - minX) / (w - 1) || 1;
    const sy = sx * 2; // character cells are about twice as tall as wide
    const h = Math.max(1, Math.floor((maxY - minY) / sy) + 1);
    const grid = Array.from({ length: h }, () => new Array(w).fill(' '));
    const cell = (p) => [Math.min(w - 1, Math.round((p.x - minX) / sx)), Math.min(h - 1, Math.round((p.y - minY) / sy))];
    let prev = null;
    for (let i = 0; i < pts.length; i++) {
      const p = pts[i];
      if (!(p.btn & 1)) { prev = null; continue; }
      const [cx, cy] = cell(p);
      if (prev) {
        // connect consecutive points while the button stays held
        const steps = Math.max(Math.abs(cx - prev[0]), Math.abs(cy - prev[1]));
        for (let k = 1; k < steps; k++) grid[Math.round(prev[1] + (cy - prev[1]) * k / steps)][Math.round(prev[0] + (cx - prev[0]) * k / steps)] = '#';
      }
      grid[cy][cx] = '#';
      prev = [cx, cy];
    }
    canvas = grid.map((r) => trimEndWhitespace(r.join(''))).join('\n');
  }
  return { reports: pts.length, clicks, end: { x, y }, drawnPoints: drawn.length, canvas };
}
