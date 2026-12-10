// crack_hash operation: dictionary attack over a single hash string.
//
// Reuses the verified hash primitives exposed by the shared EnhancedHashCracker
// (gpuHashCracker.getHashFunction gives a correct per-type digest function, and
// its rulesEngine applies hashcat-style word mangling). The wordlist comes from
// the ONE shared bundled source (wordlists.js) so built-in + custom lists are
// identical everywhere cracking happens.
//
// We run our own bounded loop here (rather than the cracker's stateful
// crackHash) so repeated recipe re-execution can never collide on the shared
// singleton's `isRunning` lock. Everything stays in-browser.

import { gpuHashCracker } from '../hashcracking.js';
import { resolveWordlist } from './wordlists.js';
import { verifyPasswordHash } from './verifyPasswordHash.js';

// Structured password-hash strings (bcrypt, argon2, scrypt, sha/md5-crypt,
// phpass, pbkdf2 family). These are not plain digests; crack them by reusing
// the verifier (verify_password_hash) over the wordlist, with a tight cap
// because they are deliberately slow.
function looksStructured(hash) {
  return /^\$/.test(hash) || /^(pbkdf2_sha(1|256|512)\$|pbkdf2:(sha1|sha256|sha512))/i.test(hash);
}
// A friendly name for the structured type, for messages.
function structuredTypeName(hash) {
  if (/^\$2[abxy]?\$/.test(hash)) return 'bcrypt';
  if (/^\$argon2(id|i|d)\$/.test(hash)) return 'argon2';
  if (/^\$scrypt\$/.test(hash) || /^\$7\$/.test(hash)) return 'scrypt';
  if (/^\$6\$/.test(hash)) return 'sha512-crypt';
  if (/^\$5\$/.test(hash)) return 'sha256-crypt';
  if (/^\$1\$/.test(hash)) return 'md5-crypt';
  if (/^\$apr1\$/.test(hash)) return 'apr1-md5';
  if (/^\$[PH]\$/.test(hash)) return 'phpass';
  if (/^pbkdf2_sha/i.test(hash)) return 'django-pbkdf2';
  if (/^pbkdf2:/i.test(hash)) return 'werkzeug-pbkdf2';
  if (/^\$pbkdf2-/i.test(hash)) return 'pbkdf2';
  const m = /^\$([a-z0-9-]+)\$/i.exec(hash);
  return m ? m[1] : 'structured hash';
}
// Candidate cap for slow structured hashes (bcrypt etc. are intentionally slow).
const SLOW_CAP = 2000;

async function crackStructured(hash, words, expand, rulesActive) {
  const typeName = structuredTypeName(hash);
  // Probe once: if the verifier does not recognise the format, say so plainly.
  const probe = await verifyPasswordHash('\x00cipher-probe\x00', hash);
  if (/^unsupported hash type:/i.test(probe) || /^Error verifying hash:/i.test(probe)) {
    return `unsupported hash type: ${typeName}`;
  }
  let tried = 0;
  for (const word of words) {
    for (const candidate of expand(word)) {
      if (tried >= SLOW_CAP) {
        return [
          `Stopped: ${typeName} is a slow hash; capped at ${SLOW_CAP} candidates without a match.`,
          'Narrow the wordlist/rules and try again.',
        ].join('\n');
      }
      tried++;
      const r = await verifyPasswordHash(candidate, hash);
      if (/^match\b/i.test(r)) {
        return ['Password found', `Password: ${candidate}`, `Hash type: ${typeName}`, `Attempts: ${tried}`].join('\n');
      }
    }
  }
  return ['Password not found', `Hash type: ${typeName}`, `Candidates tested: ${tried}${rulesActive ? ' (with rules)' : ''}`].join('\n');
}

// Engine-supported types to try, in order, when hashType is 'auto'. Keyed by
// the raw-hex digest length (and charset); each entry is a short, fast
// candidate list. Unsupported/structured formats fall back to a generic set.
function autoCandidates(hash) {
  const h = hash.trim();
  const isHex = /^[a-f0-9]+$/i.test(h);
  if (isHex) {
    switch (h.length) {
      case 16: return ['mysql_old'];
      case 32: return ['md5', 'ntlm', 'md4', 'lm'];
      case 40: return ['sha1'];
      case 64: return ['sha256'];
      case 96: return ['sha384'];
      case 128: return ['sha512'];
      default: break;
    }
  }
  // MySQL 4.1+ PASSWORD() is "*" + 40 hex.
  if (/^\*[0-9a-f]{40}$/i.test(h)) return ['mysql'];
  // Fall back to the common fast digests.
  return ['md5', 'sha1', 'sha256', 'sha512', 'ntlm'];
}

const HARD_CAP = 2_000_000; // absolute ceiling on candidate attempts

/**
 * crack_hash dispatcher.
 * @param {string} input - the target hash string
 * @param {string} wordlistName - built-in list key or 'custom'
 * @param {string} wordlist - custom newline wordlist (used when name = custom)
 * @param {string} hashType - engine hash type, or 'auto' to detect by length
 * @param {string} rules - optional hashcat-style rules (one per line)
 * @returns {Promise<string>} cracked password report or "not found"
 */
export async function crackHash(input, wordlistName, wordlist, hashType, rules) {
  const hash = String(input == null ? '' : input).trim();
  if (!hash) return 'Error: no hash provided (put the target hash in the input).';

  const listText = resolveWordlist(wordlistName, wordlist);
  let words = listText.split(/\r?\n/).map((w) => w.replace(/\r$/, '').trim()).filter((w) => w.length > 0);
  if (words.length === 0) {
    return 'Error: wordlist is empty. Pick a built-in list or paste candidates (one per line).';
  }
  // De-duplicate while preserving order.
  words = Array.from(new Set(words));

  const type = (hashType && String(hashType).trim()) || 'auto';
  const candidateTypes = type === 'auto' ? autoCandidates(hash) : [type];

  // Expand candidates with rules if supplied (reload per call so the shared
  // engine state cannot leak between calls).
  const rulesText = rules == null ? '' : String(rules).trim();
  let expand;
  if (rulesText) {
    gpuHashCracker.rulesEngine.loadRules(rulesText);
    expand = (w) => gpuHashCracker.rulesEngine.applyRules(w);
  } else {
    gpuHashCracker.rulesEngine.rules = [];
    expand = (w) => [w];
  }

  // Structured hashes (bcrypt, argon2, scrypt, sha/md5-crypt, phpass, pbkdf2):
  // crack by reusing the verifier, or report the type as unsupported. Only on
  // 'auto'; an explicit plain-digest type still takes the digest path below.
  if (type === 'auto' && looksStructured(hash)) {
    return crackStructured(hash, words, expand, !!rulesText);
  }

  const target = hash.toLowerCase();
  let tried = 0;
  const triedTypes = [];

  for (const t of candidateTypes) {
    let hashFn;
    try {
      hashFn = gpuHashCracker.getHashFunction(t);
    } catch (e) {
      // Unsupported type for this engine - skip it.
      continue;
    }
    triedTypes.push(t);

    for (const word of words) {
      const candidates = expand(word);
      for (const candidate of candidates) {
        if (tried >= HARD_CAP) {
          return `Stopped: attempt cap (${HARD_CAP}) reached without a match. Hash type(s) tried: ${triedTypes.join(', ')}.`;
        }
        tried++;
        try {
          const computed = await hashFn(candidate, {});
          if (computed != null && String(computed).toLowerCase().trim() === target) {
            return [
              'Password found',
              `Password: ${candidate}`,
              `Hash type: ${t}`,
              `Attempts: ${tried}`,
            ].join('\n');
          }
        } catch (e) {
          // bad candidate for this algorithm; keep going
        }
      }
    }
  }

  if (triedTypes.length === 0) {
    return `Password not found: no supported hash algorithm matched '${type}'. For 'auto' the length did not map to a crackable digest.`;
  }
  return [
    'Password not found',
    `Hash type(s) tried: ${triedTypes.join(', ')}`,
    `Candidates tested: ${tried}`,
  ].join('\n');
}
