export function decodeAscii85(s) {
  try {
    // Strip optional <~ ~> wrapper and all whitespace.
    let data = s.replace(/<~/, '').replace(/~>/, '').replace(/\s+/g, '');
    const result = [];

    for (let i = 0; i < data.length; ) {
      if (data[i] === 'z') {
        // 'z' shorthand for four zero bytes (only valid at group boundary).
        result.push(0, 0, 0, 0);
        i += 1;
        continue;
      }

      // Take up to 5 characters for this group.
      const groupLen = Math.min(5, data.length - i);
      let value = 0;
      for (let j = 0; j < 5; j++) {
        // Pad short final group with 'u' (0x75 => digit 84), the max digit.
        const ch = j < groupLen ? data.charCodeAt(i + j) - 33 : 84;
        value = value * 85 + ch;
      }

      // Extract 4 bytes via arithmetic (value can exceed 2^31).
      const b0 = Math.floor(value / 16777216) & 0xff;
      const b1 = Math.floor(value / 65536) & 0xff;
      const b2 = Math.floor(value / 256) & 0xff;
      const b3 = value & 0xff;
      const bytesOut = [b0, b1, b2, b3];

      // A short final group of n characters yields n - 1 bytes.
      const outLen = groupLen < 5 ? groupLen - 1 : 4;
      for (let k = 0; k < outLen; k++) result.push(bytesOut[k]);

      i += groupLen;
    }

    return new TextDecoder().decode(new Uint8Array(result));
  } catch {
    return s;
  }
}
