export function encodeBinarySpaced(s) {
  return Array.from(new TextEncoder().encode(s)).map(b => b.toString(2).padStart(8, '0')).join(' ');
}
