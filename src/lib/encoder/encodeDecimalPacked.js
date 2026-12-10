export function encodeDecimalPacked(s) {
  return Array.from(new TextEncoder().encode(s)).join(',');
}
