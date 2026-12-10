export function jsEvalFromcharcode(s) {
  const codes = [];
  for (let i = 0; i < s.length; i++) codes.push(s.charCodeAt(i));
  return `eval(String.fromCharCode(${codes.join(',')}))`;
}
