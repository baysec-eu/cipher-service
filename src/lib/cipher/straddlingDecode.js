import { straddlingBoard } from './straddlingEncode.js';

export function straddlingDecode(s, keyStr = "", blanksStr = "26") {
  const { decodeMap, blanks } = straddlingBoard(keyStr, blanksStr);
  const digits = String(s).replace(/[^0-9]/g, '');
  const prefixSet = new Set(blanks.map(String));
  let result = '';
  let i = 0;
  while (i < digits.length) {
    const d = digits[i];
    let code;
    if (prefixSet.has(d) && i + 1 < digits.length) {
      code = d + digits[i + 1];
      i += 2;
    } else {
      code = d;
      i += 1;
    }
    if (decodeMap[code] !== undefined) result += decodeMap[code];
  }
  return result;
}
