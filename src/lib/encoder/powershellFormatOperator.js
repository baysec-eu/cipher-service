export function powershellFormatOperator(s) {
  const codes = [];
  for (let i = 0; i < s.length; i++) codes.push(s.charCodeAt(i));
  const format = codes.map(() => '{0}').join('');
  return `"${format}" -f ${codes.join(',')}`;
}
