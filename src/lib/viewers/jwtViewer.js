/**
 * JWT / JWS viewer (compact, flattened JSON and general JSON serialisation).
 *
 * Header / payload / signature split with byte ranges, registered and common
 * OIDC claims explained, times rendered with expiry state, alg classification,
 * kid / jku / jwk / x5u / x5c / x5t analysis (embedded certificates and keys go
 * to `embedded`), passive findings. Optional signature verification reuses
 * jwtVerify from security/jwt.js (opts.key = HMAC secret or PEM public key).
 *
 * Exports: VIEWERS, OPS, PARAMS, parseJose(text), jwkThumbprint(jwk) -> Promise<{ sha256, sha256Hex }>
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { node, rng, result, sum, finding, viewerOp, safeParse } from './tree.js';
import { b64urlToBytes, bytesToB64url, utf8, utf8Strict, isoFromUnix, toHex } from './common.js';
import { parseJsonText, sniffString } from './textFormats.js';
import { jwtVerify } from '../security/jwt.js';

const TE = new TextEncoder();

export const HEADER_PARAMS = {
  alg: 'Signature or key-management algorithm',
  typ: 'Media type of the whole token',
  cty: 'Media type of the payload (JWT = nested token)',
  kid: 'Key identifier: selects the verification key',
  jku: 'URL of a JWK Set holding the key (remote key reference)',
  jwk: 'Public key embedded in the header',
  x5u: 'URL of an X.509 certificate chain (remote key reference)',
  x5c: 'X.509 certificate chain embedded in the header (base64 DER, leaf first)',
  x5t: 'SHA-1 thumbprint of the signing certificate',
  'x5t#S256': 'SHA-256 thumbprint of the signing certificate',
  crit: 'Extensions the recipient must understand',
  b64: 'RFC 7797: false means the payload is not base64url-encoded',
  enc: 'Content encryption algorithm (JWE)',
  zip: 'Payload compression (JWE, DEF = DEFLATE)',
  epk: 'Ephemeral public key (ECDH-ES)',
  apu: 'Agreement PartyUInfo (ECDH-ES)',
  apv: 'Agreement PartyVInfo (ECDH-ES)',
  iv: 'Initialisation vector for AES-GCM key wrapping',
  tag: 'Authentication tag for AES-GCM key wrapping',
  p2s: 'PBES2 salt input',
  p2c: 'PBES2 iteration count',
  ppt: 'PASSporT extension type',
  url: 'ACME request URL',
  nonce: 'ACME anti-replay nonce',
};

export const CLAIMS = {
  iss: 'Issuer', sub: 'Subject', aud: 'Audience', exp: 'Expiration time', nbf: 'Not before', iat: 'Issued at', jti: 'Token identifier',
  azp: 'Authorised party (OIDC client the token was issued to)', nonce: 'OIDC nonce (replay protection)', auth_time: 'Time of user authentication',
  acr: 'Authentication context class', amr: 'Authentication methods used', at_hash: 'Access token hash (OIDC)', c_hash: 'Authorisation code hash (OIDC)',
  s_hash: 'State hash (OIDC)', sid: 'Session identifier', scope: 'OAuth scopes', scp: 'OAuth scopes', client_id: 'OAuth client', cnf: 'Confirmation key (proof of possession)',
  act: 'Actor (token exchange delegation)', may_act: 'Allowed actor (token exchange)', roles: 'Roles', groups: 'Groups', entitlements: 'Entitlements',
  email: 'E-mail address', email_verified: 'E-mail verified by the issuer', name: 'Full name', given_name: 'Given name', family_name: 'Family name',
  middle_name: 'Middle name', nickname: 'Nickname', preferred_username: 'Preferred user name', profile: 'Profile URL', picture: 'Picture URL', website: 'Web site',
  gender: 'Gender', birthdate: 'Birth date', zoneinfo: 'Time zone', locale: 'Locale', phone_number: 'Phone number', phone_number_verified: 'Phone verified',
  address: 'Postal address', updated_at: 'Profile last updated', events: 'Security event (SET)', txn: 'Transaction identifier', toe: 'Time of event (SET)',
  tid: 'Azure AD tenant', oid: 'Azure AD object id', upn: 'User principal name', unique_name: 'Azure AD display identifier', appid: 'Azure AD application id',
  idp: 'Identity provider', ver: 'Token version', wids: 'Azure AD directory role template ids', token_use: 'Cognito token use', 'cognito:groups': 'Cognito groups',
  'cognito:username': 'Cognito user name', realm_access: 'Keycloak realm roles', resource_access: 'Keycloak client roles', typ: 'Token type (Keycloak)',
  session_state: 'Keycloak session', org_id: 'Organisation', htm: 'DPoP HTTP method', htu: 'DPoP HTTP URI', ath: 'DPoP access token hash', jkt: 'JWK thumbprint binding',
  orig: 'PASSporT originator', dest: 'PASSporT destination', attest: 'PASSporT attestation level',
};

const TIME_CLAIMS = new Set(['exp', 'nbf', 'iat', 'auth_time', 'updated_at', 'toe']);
const KNOWN_TYP = /^(JWT|at\+jwt|application\/(at\+)?jwt|JOSE|JOSE\+JSON|secevent\+jwt|dpop\+jwt|logout\+jwt|id_token\+jwt|token-introspection\+jwt|vc\+ld\+json|vc\+jwt|vp\+jwt|kb\+jwt|vc\+sd-jwt|dc\+sd-jwt|example\+sd-jwt|passport|openid-vci-proof\+jwt|oauth-authz-req\+jwt|entity-statement\+jwt|jwk-set\+jwt|wallet-attestation\+jwt|statuslist\+jwt|txn\+jwt)$/i;
const SENSITIVE_CLAIM = /pass(word|wd)?|secret|private|credential|ssn|social|card|cvv|iban|pin$|api[_-]?key|access[_-]?key|refresh[_-]?token/i;

export function classifyAlg(alg) {
  const a = String(alg || '');
  const r = (family, short, note, sev) => ({ family, short, note, sev });
  if (!a) return r('missing', 'no alg', 'no alg header', 'high');
  if (/^none$/i.test(a)) return r('none', 'unsigned', 'unsigned (alg=none)', 'high');
  if (/^HS(256|384|512)$/.test(a)) return r('HMAC', 'HMAC-SHA' + a.slice(2), 'HMAC-SHA' + a.slice(2) + ': symmetric shared secret; anyone who can verify can also sign; weak secrets can be brute-forced offline', 'info');
  if (/^RS(256|384|512|1)$/.test(a)) return r('RSA', 'RSA PKCS#1 v1.5', 'RSASSA-PKCS1-v1_5 with SHA-' + a.slice(2), a === 'RS1' ? 'medium' : 'info');
  if (/^PS(256|384|512)$/.test(a)) return r('RSA-PSS', 'RSA-PSS', 'RSASSA-PSS with SHA-' + a.slice(2), 'info');
  if (/^ES(256|384|512)$/.test(a)) return r('ECDSA', 'ECDSA P-' + (a === 'ES512' ? '521' : a.slice(2)), 'ECDSA on P-' + (a === 'ES512' ? '521' : a.slice(2)) + ' with SHA-' + a.slice(2), 'info');
  if (a === 'ES256K') return r('ECDSA', 'ECDSA secp256k1', 'ECDSA on secp256k1 with SHA-256', 'info');
  if (/^(EdDSA|Ed25519|Ed448)$/.test(a)) return r('EdDSA', a === 'EdDSA' ? 'EdDSA' : a, 'Edwards-curve signature (' + (a === 'EdDSA' ? 'Ed25519 or Ed448, see the key' : a) + ')', 'info');
  if (/^(ML-DSA-(44|65|87)|SLH-DSA)/.test(a)) return r('post-quantum', 'post-quantum', 'Post-quantum signature', 'info');
  if (/^(RSA1_5|RSA-OAEP(-256|-384|-512)?|A(128|192|256)KW|A(128|192|256)GCMKW|dir|ECDH-ES(\+A(128|192|256)KW)?|PBES2-HS(256|384|512)\+A(128|192|256)KW)$/.test(a)) return r('JWE key management', 'JWE key mgmt', 'key-management algorithm (this is a JWE, not a JWS)', 'info');
  return r('unknown', 'unknown', 'unrecognised algorithm', 'medium');
}

/** RFC 7638 JWK thumbprint (SHA-256, base64url and hex). Returns null when required members are missing. */
export function jwkThumbprint(jwk) {
  if (!jwk || typeof jwk !== 'object') return null;
  const req = { RSA: ['e', 'kty', 'n'], EC: ['crv', 'kty', 'x', 'y'], OKP: ['crv', 'kty', 'x'], oct: ['k', 'kty'], AKP: ['alg', 'kty', 'pub'] }[jwk.kty];
  if (!req || req.some((k) => typeof jwk[k] !== 'string')) return null;
  const canon = '{' + req.map((k) => JSON.stringify(k) + ':' + JSON.stringify(jwk[k])).join(',') + '}';
  const h = sha256(TE.encode(canon));
  return { sha256: bytesToB64url(h), sha256Hex: toHex(h), canonical: canon };
}

function plain(nd) {
  // tree node from parseJsonText -> plain JS value
  if (!nd) return undefined;
  switch (nd.type) {
    case 'object': { const o = {}; for (const c of nd.children) o[c.key] = plain(c); return o; }
    case 'array': return nd.children.map(plain);
    case 'string': return nd.value;
    case 'number': return Number(nd.value);
    case 'boolean': return nd.value === 'true';
    default: return null;
  }
}

function rel(seconds) {
  const s = Math.abs(seconds);
  if (!isFinite(s)) return 'an unbounded time';
  if (s > 3.15e10) return 'over 1000 years';
  const f = s < 120 ? Math.round(s) + ' seconds' : s < 7200 ? Math.round(s / 60) + ' minutes' : s < 172800 ? Math.round(s / 3600) + ' hours' : s < 2 * 365 * 86400 ? Math.round(s / 86400) + ' days' : Math.round(s / (365.25 * 86400)) + ' years';
  return f;
}

const MAX_DATE = 253402300799; // 9999-12-31T23:59:59Z

/**
 * Normalise a NumericDate claim. Accepts numbers and numeric strings; detects
 * millisecond values (13 digits). Returns null when the value is not numeric.
 * { t: seconds, str: bool, ms: bool, absurd: 'far future' | 'before 1970' | '', label }
 */
export function normTime(v) {
  let n = null, str = false;
  if (typeof v === 'number') n = v;
  else if (typeof v === 'string' && /^-?\d+(\.\d+)?$/.test(v.trim())) { n = Number(v.trim()); str = true; }
  if (n === null || !isFinite(n)) return null;
  let ms = false;
  if (n >= 1e12 && n < 1e15) { n = n / 1000; ms = true; }
  const MIN_DATE = -62135596800; // 0001-01-01T00:00:00Z
  const absurd = n > MAX_DATE ? 'far future (year > 9999)' : n < MIN_DATE ? 'far past (year < 1)' : n < 0 ? 'before 1970' : '';
  const label = n > MAX_DATE ? 'far future (year > 9999)' : n < MIN_DATE ? 'far past (year < 1)' : isoFromUnix(n);
  return { t: n, str, ms, absurd, label };
}

function dur(seconds) {
  if (seconds < 0) return 'negative (' + rel(seconds) + ')';
  return rel(seconds);
}

/** Map a byte range inside decoded base64url data onto the encoded segment. */
function mapRange(segStart, r) {
  if (!r) return undefined;
  const a = Math.floor(r.offset / 3) * 4;
  const b = Math.ceil((r.offset + r.length) / 3) * 4;
  return rng(segStart + a, b - a);
}

function remap(nd, segStart) {
  if (nd.raw) nd.raw = mapRange(segStart, nd.raw);
  delete nd.keyRaw;
  for (const c of nd.children || []) remap(c, segStart);
}

function decodeJsonSegment(seg) {
  const bytes = b64urlToBytes(seg);
  if (!bytes) return { error: 'not valid base64url' };
  const text = utf8Strict(bytes);
  if (text == null) return { bytes, error: 'not UTF-8 text (' + bytes.length + ' bytes)' };
  try {
    const p = parseJsonText(text);
    if (p.docs.length !== 1) return { bytes, text, error: 'not a single JSON value' };
    return { bytes, text, tree: p.docs[0], value: plain(p.docs[0]), tolerant: p.tolerant, dupes: p.dupes };
  } catch (e) {
    return { bytes, text, error: 'invalid JSON: ' + e.message };
  }
}

function analyseHeader(res, h, hNode, path) {
  const kids = hNode.children || [];
  for (const c of kids) {
    const d = HEADER_PARAMS[c.key];
    if (d) c.help = d;
  }
  const cls = classifyAlg(h.alg);
  const algNode = kids.find((c) => c.key === 'alg');
  if (algNode) { algNode.note = cls.short; algNode.help = cls.note; if (cls.sev !== 'info') algNode.flag = cls.sev; }
  if (h.kid !== undefined) {
    const k = String(h.kid);
    const kn = kids.find((c) => c.key === 'kid');
    const why = [];
    if (/['"`]/.test(k)) why.push('quotes');
    if (/[\\/]/.test(k)) why.push('path separators');
    if (/\.\.[\\/]|^[a-z]:\\|\/dev\/|\/proc\/|\/etc\//i.test(k)) why.push('path traversal / system path');
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(k) || /^(file|data|jar|ldap|ldaps|rmi):/i.test(k)) why.push('URL scheme');
    if (/[;|&$<>]|\$\(/.test(k)) why.push('shell metacharacters');
    if (/--|\bunion\b|\bselect\b|\bor\s+\d+=\d+|\bsleep\(/i.test(k)) why.push('SQL keywords');
    if (why.length) {
      const sev = why.some((w) => /traversal|SQL|shell|quotes/.test(w)) ? 'high' : 'medium';
      finding(res, sev, 'kid looks like an injection or lookup string', JSON.stringify(k) + ' contains ' + why.join(', ') + '; a verifier that uses kid in a file path, query or command can be steered.', path + '.kid');
      if (kn) { kn.flag = sev; kn.note = 'suspicious kid'; }
    }
  }
  for (const u of ['jku', 'x5u']) {
    if (h[u] !== undefined) {
      finding(res, 'medium', u + ' remote key reference', String(h[u]) + ' - a verifier that follows it without an allow-list trusts keys chosen by the token sender.', path + '.' + u);
      const n = kids.find((c) => c.key === u); if (n) n.flag = 'medium';
    }
  }
  if (h.jwk && typeof h.jwk === 'object') {
    const tp = jwkThumbprint(h.jwk);
    const n = kids.find((c) => c.key === 'jwk');
    if (n) {
      n.flag = 'medium';
      if (tp) n.children.push(node('thumbprint (RFC 7638, SHA-256)', 'derived', tp.sha256, { note: tp.sha256Hex }));
      if (h.jwk.d || h.jwk.p || h.jwk.k || h.jwk.kty === 'oct') { n.flag = 'high'; finding(res, 'high', 'Private or secret key material in the jwk header', 'The embedded JWK ' + (h.jwk.kty === 'oct' ? 'is a symmetric (oct) key' : 'contains ' + ['d', 'p', 'q', 'k'].filter((x) => h.jwk[x]).join(', ')) + '; anyone holding the token holds the key.', path + '.jwk'); }
    }
    const secretMaterial = !!(h.jwk.d || h.jwk.p || h.jwk.k || h.jwk.kty === 'oct');
    if (!secretMaterial) finding(res, 'medium', 'Embedded public key (jwk)', 'Verifiers must not trust a key supplied by the token itself unless it is pinned elsewhere.' + (tp ? ' Thumbprint ' + tp.sha256 + '.' : ''), path + '.jwk');
    res.embedded.push({ label: 'header jwk', text: JSON.stringify(h.jwk, null, 2), hint: 'jwks' });
  }
  if (Array.isArray(h.x5c)) {
    h.x5c.forEach((c, i) => {
      let der = null;
      try { der = b64urlToBytes(String(c).replace(/\s+/g, '')); } catch { der = null; }
      if (der && der.length) {
        const fp = toHex(sha256(der));
        res.embedded.push({ label: 'x5c[' + i + '] certificate' + (i === 0 ? ' (signing certificate)' : ''), bytes: der, hint: 'x509' });
        const n = kids.find((k) => k.key === 'x5c');
        if (n && n.children[i]) n.children[i].note = 'DER certificate, ' + der.length + ' bytes, SHA-256 ' + fp;
        if (i === 0 && h['x5t#S256'] && h['x5t#S256'] !== bytesToB64url(sha256(der))) finding(res, 'medium', 'x5t#S256 does not match x5c[0]', 'Thumbprint header and embedded certificate disagree.', path + '.x5t#S256');
      } else res.warnings.push('x5c[' + i + '] is not valid base64.');
    });
    finding(res, 'info', 'Certificate chain embedded (x5c)', h.x5c.length + ' certificate(s); verifiers must validate the chain to a trusted root.', path + '.x5c');
  }
  if (Array.isArray(h.crit)) {
    finding(res, 'low', 'crit header', 'Recipients must reject the token unless they understand: ' + h.crit.join(', '), path + '.crit');
    for (const c of h.crit) if (!(c in h)) finding(res, 'medium', 'crit lists a parameter that is not present', String(c), path + '.crit');
  }
  if (h.b64 === false) finding(res, 'low', 'Unencoded payload (b64=false, RFC 7797)', 'Payload is used as-is in the signing input.', path + '.b64');
  if (h.typ !== undefined && !KNOWN_TYP.test(String(h.typ))) finding(res, 'low', 'Unusual typ', JSON.stringify(h.typ), path + '.typ');
  if (h.cty !== undefined && !/^(JWT|json|application\/json)$/i.test(String(h.cty))) finding(res, 'low', 'Unusual cty', JSON.stringify(h.cty), path + '.cty');
  return cls;
}

function analysePayload(res, p, pNode, now) {
  if (!p || typeof p !== 'object' || Array.isArray(p)) return;
  for (const c of pNode.children || []) {
    const d = CLAIMS[c.key];
    if (TIME_CLAIMS.has(c.key)) {
      const nt = normTime(c.type === 'number' ? Number(c.value) : c.value);
      if (d) c.help = d;
      if (!nt) {
        c.note = 'not a NumericDate';
        c.flag = 'low';
        finding(res, 'low', 'Non-numeric ' + c.key, 'Value ' + JSON.stringify(c.value) + '; many libraries ignore or reject it.', 'payload.' + c.key);
        continue;
      }
      const t = nt.t;
      let state = '';
      if (nt.absurd === 'far future (year > 9999)') state = '';
      else if (c.key === 'exp') state = t < now ? 'expired ' + rel(now - t) + ' ago' : 'in ' + rel(t - now);
      else if (c.key === 'nbf') state = t > now ? 'not yet valid, ' + rel(t - now) + ' left' : 'valid since ' + rel(now - t);
      else state = t > now + 60 ? 'in the future' : rel(now - t) + ' ago';
      c.note = [nt.label, state, nt.ms ? 'milliseconds' : '', nt.str ? 'string value' : ''].filter(Boolean).join(', ');
      if ((c.key === 'exp' && t < now) || (c.key === 'nbf' && t > now) || (c.key === 'iat' && t > now + 300) || nt.absurd) c.flag = 'medium';
      if (nt.str) finding(res, 'low', c.key + ' is a string', 'Value ' + JSON.stringify(c.value) + ' read as ' + nt.label + '; RFC 7519 requires a number and many libraries reject or ignore strings.', 'payload.' + c.key);
      if (nt.ms) finding(res, 'low', c.key + ' looks like milliseconds', 'Value ' + c.value + ' read as ' + nt.label + '; libraries expecting seconds read it as ' + (Number(c.value) > MAX_DATE ? 'far future' : isoFromUnix(Number(c.value))) + '.', 'payload.' + c.key);
      if (nt.absurd === 'far future (year > 9999)') finding(res, 'medium', c.key + ' is beyond year 9999', 'Value ' + c.value + '; effectively never ' + (c.key === 'exp' ? 'expires' : 'reached') + '.', 'payload.' + c.key);
      if (t < 0 && (c.key === 'iat' || c.key === 'nbf' || c.key === 'auth_time')) finding(res, 'medium', 'Negative ' + c.key, 'Value ' + c.value + ' is before 1970.', 'payload.' + c.key);
    } else if (d) c.help = d;
    if (SENSITIVE_CLAIM.test(c.key)) {
      c.flag = 'high';
      finding(res, 'high', 'Sensitive-looking claim "' + c.key + '"', 'JWT payloads are only encoded, not encrypted; anyone holding the token can read it.', 'payload.' + c.key);
    }
  }
  // sensitive values anywhere
  (function scan(nd, path) {
    for (const c of nd.children || []) {
      const pth = path + '.' + c.key;
      if (c.type === 'string') {
        if (/^-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(c.value)) { c.flag = 'high'; finding(res, 'high', 'Private key inside the payload', pth, pth); }
        else if (/\b(AKIA|ASIA)[A-Z0-9]{16}\b/.test(c.value)) { c.flag = 'high'; finding(res, 'high', 'AWS access key id in the payload', pth, pth); }
        else if (/\b\d{13,19}\b/.test(c.value) && luhn(c.value.match(/\b\d{13,19}\b/)[0])) { c.flag = 'medium'; finding(res, 'medium', 'Card-number-like value in the payload', pth, pth); }
        const sn = sniffString(c.value);
        if (sn.hint === 'jwt' || sn.hint === 'jwe') { finding(res, 'info', 'Token nested in claim ' + c.key, sn.note, pth); res.embedded.push({ label: 'claim ' + pth.replace(/^payload\./, ''), text: c.value, hint: sn.hint }); }
      }
      if (c.children) scan(c, pth);
    }
  })(pNode, 'payload');
  const T = (k) => { const n = normTime(p[k]); return n ? n.t : null; };
  const exp = T('exp');
  const nbf = T('nbf');
  const iat = T('iat');
  if (p.exp === undefined) finding(res, 'medium', 'No exp claim', 'The token never expires unless the verifier enforces its own lifetime.', 'payload');
  else if (exp !== null && exp < now) finding(res, 'medium', 'Token expired', 'exp ' + isoFromUnix(exp) + ' (' + rel(now - exp) + ' ago).', 'payload.exp');
  if (nbf !== null && nbf > now && nbf <= MAX_DATE) finding(res, 'medium', 'Token not yet valid', 'nbf ' + isoFromUnix(nbf) + ' (in ' + rel(nbf - now) + ').', 'payload.nbf');
  if (iat !== null && iat > now + 300 && iat <= MAX_DATE) finding(res, 'low', 'iat in the future', isoFromUnix(iat), 'payload.iat');
  const start = iat !== null ? iat : nbf;
  if (exp !== null && start !== null) {
    const life = exp - start;
    if (life < 0) finding(res, 'medium', 'exp is before iat/nbf', dur(life), 'payload.exp');
    else if (life > 365 * 86400) finding(res, 'medium', 'Very long lifetime', dur(life) + ' between ' + (iat !== null ? 'iat' : 'nbf') + ' and exp.', 'payload.exp');
    else if (life > 7 * 86400) finding(res, 'low', 'Long lifetime', dur(life) + ' between ' + (iat !== null ? 'iat' : 'nbf') + ' and exp.', 'payload.exp');
  }
  if (p.aud === undefined && p.iss !== undefined) finding(res, 'info', 'No aud claim', 'Without an audience the token is accepted by any service trusting this issuer.', 'payload');
}

function luhn(d) {
  let s = 0, alt = false;
  for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; }
  return s % 10 === 0;
}

function lifetimeSummary(res, p, now) {
  if (!p || typeof p !== 'object') return;
  const e = normTime(p.exp);
  if (p.exp === undefined) sum(res, 'Expires', 'never (no exp)');
  else if (!e) sum(res, 'Expires', 'invalid exp');
  else if (e.absurd === 'far future (year > 9999)') sum(res, 'Expires', 'far future (year > 9999)');
  else sum(res, 'Expires', e.label + (e.t < now ? ' (expired)' : ' (in ' + rel(e.t - now) + ')') + (e.str ? ', string' : '') + (e.ms ? ', ms' : ''));
  const ia = normTime(p.iat);
  if (ia) sum(res, 'Issued', ia.label);
  if (p.iss !== undefined) sum(res, 'Issuer', typeof p.iss === 'string' ? p.iss : JSON.stringify(p.iss));
  if (p.sub !== undefined) sum(res, 'Subject', typeof p.sub === 'string' ? p.sub : JSON.stringify(p.sub));
  if (p.aud !== undefined) sum(res, 'Audience', Array.isArray(p.aud) ? p.aud.join(', ') : String(p.aud));
}

/** Parse one JWS signature block (header JSON segment + signature) into nodes. */
function signatureBlock(res, label, protB64, protStart, unprot, sigB64, sigStart, now, path) {
  const kids = [];
  const hd = decodeJsonSegment(protB64 || '');
  let header = {};
  if (protB64 !== undefined) {
    if (hd.tree) {
      remap(hd.tree, protStart);
      const hn = node('protected header', 'object', undefined, { raw: rng(protStart, protB64.length), children: hd.tree.children, note: 'base64url JSON, ' + hd.bytes.length + ' bytes' });
      header = hd.value || {};
      kids.push(hn);
      for (const d of hd.dupes || []) finding(res, 'high', 'Duplicate header parameter', d + ' (parsers disagree which value wins).', path);
    } else {
      kids.push(node('protected header', 'invalid', protB64, { raw: rng(protStart, protB64.length), flag: 'high', note: hd.error }));
      res.warnings.push(label + ' header: ' + hd.error + '.');
    }
  }
  if (unprot && typeof unprot === 'object') {
    const un = node('unprotected header', 'object', undefined, { children: Object.entries(unprot).map(([k, v]) => node(k, typeof v, typeof v === 'string' ? v : JSON.stringify(v), { help: HEADER_PARAMS[k] })) });
    kids.push(un);
    for (const k of Object.keys(unprot)) if (k in header) finding(res, 'high', 'Parameter in both protected and unprotected header', k, path);
    header = { ...unprot, ...header };
    if (unprot.alg !== undefined && hd.value && hd.value.alg === undefined) finding(res, 'medium', 'alg only in the unprotected header', 'The algorithm is not covered by the signature.', path);
  }
  const cls = analyseHeader(res, header, kids.find((k) => k.key === 'protected header' && k.type === 'object') || node('h', 'object', undefined, { children: [] }), path);
  const sigBytes = sigB64 ? b64urlToBytes(sigB64) : new Uint8Array(0);
  const sn = node('signature', 'bytes', sigB64 || '(empty)', { raw: sigB64 ? rng(sigStart, sigB64.length) : undefined });
  if (!sigB64) { sn.flag = 'high'; sn.note = 'empty: token is unsigned'; }
  else if (!sigBytes) { sn.flag = 'medium'; sn.note = 'not valid base64url'; }
  else {
    const expect = { HS256: 32, HS384: 48, HS512: 64, ES256: 64, ES256K: 64, ES384: 96, ES512: 132, EdDSA: [64, 114], Ed25519: 64, Ed448: 114 }[header.alg];
    let note = sigBytes.length + ' bytes';
    if (/^(RS|PS)/.test(header.alg || '')) note += ' (RSA modulus ' + sigBytes.length * 8 + ' bits)';
    sn.note = note;
    sn.children = [node('hex', 'bytes', toHex(sigBytes))];
    if (expect !== undefined && !(Array.isArray(expect) ? expect.includes(sigBytes.length) : expect === sigBytes.length)) {
      sn.flag = 'medium';
      finding(res, 'medium', 'Signature length does not match ' + header.alg, sigBytes.length + ' bytes, expected ' + expect + (sigBytes[0] === 0x30 && /^ES/.test(header.alg) ? ' (looks DER-encoded; JOSE uses raw r||s)' : '') + '.', path + '.signature');
    }
    if (/^ES/.test(header.alg || '') && sigBytes.length >= 64 && sigBytes.every((b, i) => i >= sigBytes.length || b === 0)) { sn.flag = 'high'; finding(res, 'high', 'All-zero ECDSA signature', 'r = s = 0 (CVE-2022-21449 style).', path + '.signature'); }
    if (sigBytes.length > 0 && sigBytes.length < 16 && cls.family !== 'none') { sn.flag = 'medium'; finding(res, 'medium', 'Very short signature', sigBytes.length + ' bytes.', path + '.signature'); }
  }
  kids.push(sn);
  if (cls.family === 'none') finding(res, 'high', 'Unsigned token', 'alg=none; any party can forge it.', path + '.alg');
  else if (cls.family === 'missing') finding(res, 'medium', 'No alg header', 'The header has no alg; this is not a valid JWS and verifiers reject it.', path + '.alg');
  else if (!sigB64) finding(res, 'high', 'Empty signature', 'alg ' + header.alg + ' but no signature bytes.', path + '.signature');
  if (cls.family === 'unknown') finding(res, 'medium', 'Unrecognised algorithm', String(header.alg), path + '.alg');
  if (cls.family === 'JWE key management') finding(res, 'medium', 'JWE algorithm in a JWS', String(header.alg), path + '.alg');
  return { node: node(label, 'signature block', undefined, { children: kids }), header, cls };
}

function payloadNode(res, payB64, payStart, header, now) {
  if (header.b64 === false) {
    return { node: node('payload', 'string', payB64, { raw: rng(payStart, payB64.length), note: 'unencoded (b64=false)' }), value: null };
  }
  if (payB64 === '') return { node: node('payload', 'detached', '(empty: detached payload)', { note: 'RFC 7515 appendix F' }), value: null };
  const pd = decodeJsonSegment(payB64);
  if (pd.tree) {
    remap(pd.tree, payStart);
    const pn = node('payload', pd.tree.type, undefined, { raw: rng(payStart, payB64.length), children: pd.tree.children, note: 'base64url JSON, ' + pd.bytes.length + ' bytes' });
    if (pd.tree.type !== 'object') { pn.value = pd.tree.value; res.warnings.push('Payload is JSON but not an object (JWT claims must be an object).'); }
    for (const d of pd.dupes || []) finding(res, 'high', 'Duplicate claim', d.replace(/^\$/, 'payload') + ' (parsers disagree which value wins).', 'payload');
    return { node: pn, value: pd.value };
  }
  const n = node('payload', 'bytes', pd.text != null ? pd.text : (pd.bytes ? toHex(pd.bytes) : payB64), { raw: rng(payStart, payB64.length), note: pd.error });
  if (pd.text && sniffString(pd.text).hint) {
    const sn = sniffString(pd.text);
    finding(res, 'info', 'Nested token in payload', sn.note, 'payload');
    res.embedded.push({ label: 'nested token (payload)', text: pd.text.trim(), hint: sn.hint });
  } else if (/^JWT$/i.test(header.cty || '')) res.warnings.push('cty is JWT but the payload is not a token.');
  else if (pd.bytes) res.embedded.push({ label: 'payload bytes', bytes: pd.bytes, hint: 'auto' });
  return { node: n, value: null };
}

/** Parse compact or JSON-serialised JWS text. */
export async function parseJose(text, opts = {}) {
  const res = result('JWT');
  const now = opts.now !== undefined ? opts.now : Math.floor(Date.now() / 1000);
  const raw = String(text);
  const lead = raw.length - raw.replace(/^\s+/, '').length;
  const t = raw.trim().replace(/^Bearer\s+/i, '');
  const tLead = lead + (raw.trim().length - t.length);
  let header = {}, payload = null, compact = null;
  if (t[0] === '{') {
    let doc;
    try { doc = JSON.parse(t); } catch (e) { res.warnings.push('Not valid JSON: ' + e.message); return res; }
    if (typeof doc.payload !== 'string') { res.warnings.push('JSON serialisation without a string "payload" member.'); return res; }
    const sigs = Array.isArray(doc.signatures) ? doc.signatures : [{ protected: doc.protected, header: doc.header, signature: doc.signature }];
    res.format = Array.isArray(doc.signatures) ? 'JWS (general JSON serialisation, ' + sigs.length + ' signature' + (sigs.length === 1 ? '' : 's') + ')' : 'JWS (flattened JSON serialisation)';
    const pos = (s) => (s ? tLead + t.indexOf('"' + s + '"') + 1 : 0);
    sigs.forEach((sg, i) => {
      const b = signatureBlock(res, sigs.length > 1 ? 'signature ' + (i + 1) : 'signature block', sg.protected, pos(sg.protected), sg.header, sg.signature, pos(sg.signature), now, 'signatures[' + i + ']');
      res.tree.children.push(b.node);
      if (i === 0) header = b.header;
    });
    const pn = payloadNode(res, doc.payload, pos(doc.payload), header, now);
    res.tree.children.splice(0, 0, pn.node);
    payload = pn.value;
  } else {
    const parts = t.split('.');
    if (parts.length === 5) { res.warnings.push('Five segments: this is a JWE (encrypted); open it with the JWE viewer.'); res.format = 'JWE (compact)'; }
    if (parts.length < 2) { res.warnings.push('Not a JWT: expected header.payload.signature (found ' + parts.length + ' segment).'); return res; }
    if (parts.length > 3 && parts.length !== 5) res.warnings.push(parts.length + ' segments; a JWS has 3.');
    compact = parts;
    let o = tLead;
    const starts = parts.map((p) => { const s = o; o += p.length + 1; return s; });
    const b = signatureBlock(res, 'signature block', parts[0], starts[0], null, parts[2] || '', starts[2], now, 'header');
    header = b.header;
    const hn = b.node.children.find((k) => k.key === 'protected header');
    if (hn) hn.key = 'header';
    const pn = payloadNode(res, parts[1], starts[1], header, now);
    payload = pn.value;
    res.tree.children.push(hn || node('header', 'missing', ''), pn.node, ...b.node.children.filter((k) => k !== hn));
    res.format = parts.length === 3 || parts.length === 2 ? (classifyAlg(header.alg).family === 'none' ? 'JWT (unsigned)' : 'JWT / JWS (compact)') : res.format;
    if (/^JWT$/i.test(header.cty || '')) res.format += ', nested';
  }
  res.ok = !!(header && Object.keys(header).length);
  const pTree = res.tree.children.find((k) => k.key === 'payload');
  if (payload && pTree) analysePayload(res, payload, pTree, now);
  const cls = classifyAlg(header.alg);
  sum(res, 'Algorithm', (header.alg || '(none)') + ' - ' + cls.family);
  if (header.typ) sum(res, 'Type', header.typ);
  if (header.kid !== undefined) sum(res, 'Key id', String(header.kid));
  lifetimeSummary(res, payload, now);
  if (opts.key && compact && compact.length === 3) {
    try {
      const v = await jwtVerify(compact.join('.'), opts.key);
      const line = (v.match(/VALID SIGNATURE: [^\n]*/) || [v.split('\n')[0]])[0];
      res.tree.children.push(node('verification', 'result', line, { flag: /: YES/.test(line) ? undefined : 'high', note: 'checked with the supplied key' }));
      sum(res, 'Signature', line.replace('VALID SIGNATURE: ', ''));
      if (!/: YES/.test(line)) finding(res, 'high', 'Signature does not verify with the supplied key', line);
    } catch (e) { res.warnings.push('Verification failed: ' + e.message); }
  } else if (opts.key) res.warnings.push('Verification with a key is supported for compact tokens only.');
  return res;
}

/** Decode a base64url JOSE header segment to a plain object, or null. */
export function joseHeader(seg) {
  const b = b64urlToBytes(seg);
  if (!b || !b.length || b.length > 65536) return null;
  const t = utf8Strict(b);
  if (t == null || !/^\s*\{/.test(t)) return null;
  try { const o = JSON.parse(t); return o && typeof o === 'object' && !Array.isArray(o) ? o : null; } catch { return null; }
}

const jwtViewerDef = {
  id: 'jwt',
  label: 'JWT / JWS',
  group: 'Tokens',
  detect(bytes, text) {
    if (text == null) return 0;
    if (text.length > 1 << 20) return 0;
    const t = text.trim().replace(/^Bearer\s+/i, '');
    if (/^[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*$/.test(t)) {
      // a JWS header is a JSON object naming alg (or at least typ)
      const h = joseHeader(t.split('.')[0]);
      if (!h) return 0;
      if (typeof h.alg === 'string') return t.startsWith('eyJ') ? 0.98 : 0.9;
      if (typeof h.typ === 'string' && /jwt|jose/i.test(h.typ)) return 0.7;
      return 0;
    }
    if (/^\{[\s\S]*"payload"\s*:[\s\S]*"(signature|signatures)"\s*:/.test(t)) return 0.97;
    return 0;
  },
  parse: safeParse('JWT', (bytes, text, opts) => parseJose(text != null ? text : utf8(bytes), opts)),
};

export const VIEWERS = [jwtViewerDef];

export const PARAMS = {
  viewersJwtKey: { type: 'text', label: 'Verification key (optional)', description: 'HMAC secret, public key or JWKS (key picked by kid); empty skips signature verification', default: '', placeholder: 'secret or -----BEGIN PUBLIC KEY-----' },
};

export const OPS = [
  { id: 'jwt_inspect', name: 'JWT / JWS Inspector', category: 'security', func: viewerOp(jwtViewerDef, 'JWT / JWS Inspector', (key) => ({ key: key || '' })), params: ['viewersJwtKey'] },
];
