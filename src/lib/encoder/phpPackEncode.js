export function phpPackEncode(s) {
  const codes = [];
  for (let i = 0; i < s.length; i++) codes.push(s.charCodeAt(i));
  return `pack("C*",${codes.join(',')})`;
}
