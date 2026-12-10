export function htmlDecimalEntities(s) {
  return Array.from(s).map(c => `&#${c.codePointAt(0)};`).join('');
}
