export function encodeOctal(s) {
  return Array.from(new TextEncoder().encode(s)).map(b => b.toString(8)).join(' ');
}
