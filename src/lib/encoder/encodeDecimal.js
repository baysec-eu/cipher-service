export function encodeDecimal(s) {
  return Array.from(new TextEncoder().encode(s)).join(' ');
}
