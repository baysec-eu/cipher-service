export function htmlHexEntitiesLeadingZeros(s) {
  return Array.from(s).map(c => `&#x${c.codePointAt(0).toString(16).padStart(8, '0')};`).join('');
}
