/**
 * Defang/Refang operations for URLs and IP addresses.
 * Used to safely share indicators of compromise (IOCs) without creating clickable links.
 */

/**
 * Defang a URL by replacing protocol and dots to make it non-clickable.
 * - `http` / `https` -> `hxxp` / `hxxps`
 * - `://` -> `[://]`
 * - dots in the domain portion -> `[.]`
 * @param {string} input - The URL to defang
 * @returns {string} The defanged URL
 */
export function defangUrl(input) {
  if (typeof input !== 'string' || input.length === 0) {
    return '';
  }

  // Every URL in the text is defanged (not only the first): scheme, "://" and
  // the dots of its host. Already-defanged parts are left as they are.
  const urlRe = /\b(h(?:tt|xx)ps?|ftp|fxp)(:\/\/|\[:\/\/\])([^\s/?#<>"']+)/gi;
  if (!urlRe.test(input)) {
    // No scheme anywhere: treat the input as a bare host/URL and defang all dots.
    return input.replace(/(?<!\[)\.(?!\])/g, '[.]');
  }
  urlRe.lastIndex = 0;
  return input.replace(urlRe, (m, scheme, sep, host) => {
    const sch = scheme.replace(/^http/i, (h) => (h[0] === 'H' ? 'HXXP' : 'hxxp')).replace(/^ftp/i, 'fxp');
    return `${sch}[://]${host.replace(/(?<!\[)\.(?!\])/g, '[.]')}`;
  });
}

/**
 * Refang a previously defanged URL back to its original form.
 * @param {string} input - The defanged URL
 * @returns {string} The refanged (original) URL
 */
export function refangUrl(input) {
  if (typeof input !== 'string' || input.length === 0) {
    return '';
  }

  let result = input;

  // Replace hxxps/hxxp back to https/http
  // hxxp(s) -> http(s), keeping the original letter case; fxp -> ftp
  result = result.replace(/hxxp/gi, (m) => m.replace(/x/g, 't').replace(/X/g, 'T'));
  result = result.replace(/\bfxp(?=\[?:\/\/)/gi, (m) => m.replace(/x/g, 't').replace(/X/g, 'T'));

  // Replace [://] back to ://
  result = result.replace(/\[:\/\/\]/g, '://');

  // Replace [.] back to .
  result = result.replace(/\[\.\]/g, '.');

  return result;
}

/**
 * Defang an IP address by replacing dots with [.]
 * @param {string} input - The IP address to defang
 * @returns {string} The defanged IP address
 */
export function defangIp(input) {
  if (typeof input !== 'string' || input.length === 0) {
    return '';
  }

  return input.replace(/\./g, '[.]');
}

/**
 * Refang a previously defanged IP address.
 * @param {string} input - The defanged IP address
 * @returns {string} The refanged IP address
 */
export function refangIp(input) {
  if (typeof input !== 'string' || input.length === 0) {
    return '';
  }

  return input.replace(/\[\.\]/g, '.');
}
