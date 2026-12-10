// Enigma machine (M3 / Wehrmacht). Self-reciprocal: the same operation both
// enciphers and deciphers given identical settings.
//
// Configurable: rotors (I-V), reflector (B/C), ring settings, initial rotor
// positions (Grundstellung) and plugboard (Steckerbrett).
//
// Rotor order in all string params is LEFT MIDDLE RIGHT (as shown in the
// machine's windows). Only letters A-Z are enciphered; other characters pass
// through unchanged (they do not step the rotors).

const A = 65;
const idx = ch => ch.charCodeAt(0) - A;
const chr = i => String.fromCharCode(A + ((i % 26) + 26) % 26);

const ROTORS = {
  I:   { wiring: 'EKMFLGDQVZNTOWYHXUSPAIBRCJ', notch: 'Q' },
  II:  { wiring: 'AJDKSIRUXBLHWTMCQGZNPYFVOE', notch: 'E' },
  III: { wiring: 'BDFHJLCPRTXVZNYEIWGAKMUSQO', notch: 'V' },
  IV:  { wiring: 'ESOVPZJAYQUIRHXLNFTGKDCMWB', notch: 'J' },
  V:   { wiring: 'VZBRGITYUPSDNHLXAWMJQOFECK', notch: 'Z' }
};

const REFLECTORS = {
  B: 'YRUHQSLDPXNGOKMIEBFZCWVJAT',
  C: 'FVPJIAOYEDRZXWGCTKUQSBNMHL'
};

function parseList(str, fallback) {
  const parts = String(str || '').toUpperCase().trim().split(/[\s,\-]+/).filter(Boolean);
  return parts.length ? parts : fallback;
}

function buildPlugboard(str) {
  const map = {};
  for (let i = 0; i < 26; i++) map[i] = i;
  const pairs = String(str || '').toUpperCase().replace(/[^A-Z]/g, ' ').trim().split(/\s+/).filter(Boolean);
  for (const pair of pairs) {
    if (pair.length === 2) {
      const a = idx(pair[0]);
      const b = idx(pair[1]);
      map[a] = b;
      map[b] = a;
    }
  }
  return map;
}

function rotorForward(wiring, c, pos, ring) {
  const shift = pos - ring;
  const entry = ((c + shift) % 26 + 26) % 26;
  const mapped = idx(wiring[entry]);
  return ((mapped - shift) % 26 + 26) % 26;
}

function rotorBackward(inverse, c, pos, ring) {
  const shift = pos - ring;
  const entry = ((c + shift) % 26 + 26) % 26;
  const mapped = inverse[entry];
  return ((mapped - shift) % 26 + 26) % 26;
}

export function enigmaCipher(s, rotorsStr = 'I II III', reflectorStr = 'B', ringsStr = 'AAA', positionsStr = 'AAA', plugboardStr = '') {
  const rotorNames = parseList(rotorsStr, ['I', 'II', 'III']).slice(0, 3);
  while (rotorNames.length < 3) rotorNames.unshift('I');
  const rotors = rotorNames.map(n => ROTORS[n] || ROTORS.I);

  const reflName = String(reflectorStr || 'B').toUpperCase().replace(/[^BC]/g, '') || 'B';
  const reflector = REFLECTORS[reflName] || REFLECTORS.B;

  const parseSettings = (str, fb) => {
    const t = String(str || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
    const out = [];
    for (let i = 0; i < 3; i++) {
      const ch = t[i];
      if (ch === undefined) { out.push(fb); }
      else if (/[0-9]/.test(ch)) { out.push(0); } // single digit unreliable; treat as A
      else { out.push(idx(ch)); }
    }
    return out;
  };

  // Ring/position as letters (AAA). Support numeric-letter like "A B C".
  const rings = parseSettings(ringsStr, 0);
  const positions = parseSettings(positionsStr, 0); // [left, middle, right]

  const plug = buildPlugboard(plugboardStr);

  // Precompute inverse wirings.
  const inverses = rotors.map(r => {
    const inv = new Array(26);
    for (let i = 0; i < 26; i++) inv[idx(r.wiring[i])] = i;
    return inv;
  });
  const notches = rotors.map(r => idx(r.notch));

  // pos[0]=left, pos[1]=middle, pos[2]=right
  const pos = positions.slice();

  const step = () => {
    const mAtNotch = pos[1] === notches[1];
    const rAtNotch = pos[2] === notches[2];
    if (mAtNotch) {
      pos[0] = (pos[0] + 1) % 26;
      pos[1] = (pos[1] + 1) % 26;
    } else if (rAtNotch) {
      pos[1] = (pos[1] + 1) % 26;
    }
    pos[2] = (pos[2] + 1) % 26;
  };

  let result = '';
  for (const rawCh of String(s)) {
    const upper = rawCh.toUpperCase();
    if (!/[A-Z]/.test(upper)) { result += rawCh; continue; }

    step();

    let c = idx(upper);
    c = plug[c];
    // Right -> Middle -> Left (forward)
    c = rotorForward(rotors[2].wiring, c, pos[2], rings[2]);
    c = rotorForward(rotors[1].wiring, c, pos[1], rings[1]);
    c = rotorForward(rotors[0].wiring, c, pos[0], rings[0]);
    // Reflector
    c = idx(reflector[c]);
    // Left -> Middle -> Right (backward)
    c = rotorBackward(inverses[0], c, pos[0], rings[0]);
    c = rotorBackward(inverses[1], c, pos[1], rings[1]);
    c = rotorBackward(inverses[2], c, pos[2], rings[2]);
    c = plug[c];

    result += chr(c);
  }
  return result;
}
