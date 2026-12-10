export function uudecode(s) {
  try {
    const lines = s.split('\n');
    const bytes = [];

    for (const line of lines) {
      if (!line) continue;
      if (line.startsWith('begin ')) continue;
      if (line === 'end' || line === '`') break;

      // First character encodes the number of data bytes on this line.
      const lineLength = (line.charCodeAt(0) - 32) & 0x3f;
      if (lineLength <= 0) continue;

      const data = line.substring(1);
      const lineBytes = [];
      for (let j = 0; j < data.length; j += 4) {
        // Decode 4 encoded chars into 3 bytes. Grave (96) and space (32)
        // both represent the value 0.
        const c = [0, 1, 2, 3].map(k => {
          const code = data.charCodeAt(j + k);
          return (((Number.isNaN(code) ? 96 : code) - 32) & 0x3f);
        });
        const combined = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3];
        lineBytes.push((combined >> 16) & 0xff, (combined >> 8) & 0xff, combined & 0xff);
      }

      // Only the declared number of bytes are real; the rest is padding.
      for (let k = 0; k < lineLength && k < lineBytes.length; k++) bytes.push(lineBytes[k]);
    }

    return new TextDecoder().decode(new Uint8Array(bytes));
  } catch {
    return s;
  }
}
