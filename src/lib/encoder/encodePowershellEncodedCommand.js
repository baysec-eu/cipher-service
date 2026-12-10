// Encode text/script into the value accepted by `powershell -EncodedCommand`:
// the Base64 of the script's UTF-16LE (little-endian, no BOM) bytes.
// Inverse of decodePowershellEncodedCommand (base64 -> UTF-16LE text).
// With pwshPrefix=true the output is prefixed with "powershell -enc " so it is
// a paste-ready command line (the decoder tolerates and strips that prefix).
export function encodePowershellEncodedCommand(input, pwshPrefix = false) {
  const s = String(input ?? '');

  // UTF-16LE bytes. charCodeAt yields UTF-16 code units (surrogate pairs for
  // astral characters), which is exactly what UTF-16LE expects.
  let bin = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    bin += String.fromCharCode(c & 0xff, (c >> 8) & 0xff);
  }

  const b64 = btoa(bin);
  const prefix = pwshPrefix === true || pwshPrefix === 'true' || pwshPrefix === '1';
  return prefix ? `powershell -enc ${b64}` : b64;
}
