export function htmlHexEntities(s) {
  return Array.from(s).map(c => `&#x${c.codePointAt(0).toString(16)};`).join('');
}
