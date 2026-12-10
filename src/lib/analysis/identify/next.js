// "What next": one-click suggestions for each hypothesis. A suggestion is
// { kind: 'op', id, params? } (an operation of the catalogue, opened with these
// parameters) or { kind: 'view', id } (a workbench view: substitution, binary,
// structured, steganography). tests/identify.test.mjs checks that every op id
// used here exists in src/lib/opCatalog.js.

export const OP_LABEL = {
  caesar: 'Caesar', atbash: 'Atbash', affine_decode: 'Affine decode', caesar_bruteforce: 'Caesar brute force',
  solve_substitution: 'Solve substitution', solve_vigenere: 'Solve Vigenere', autokey_decode: 'Autokey decode',
  runningkey_decode: 'Running key decode', detect_transposition_period: 'Transposition period', playfair_decode: 'Playfair decode',
  hill_decode: 'Hill decode', foursquare_decode: 'Four-square decode', bifid_decode: 'Bifid decode', trifid_decode: 'Trifid decode',
  adfgx_decode: 'ADFGX decode', fractionated_morse_decode: 'Fractionated Morse decode', solve_homophonic: 'Solve homophonic',
  polybius_decode: 'Polybius decode', nihilist_decode: 'Nihilist decode', identify_hash: 'Identify hash',
  verify_password_hash: 'Verify password hash', detect_input: 'Detect input', detect_file_type: 'Detect file type',
  substitution: 'Substitution view', binary: 'Files view', structured: 'Data view',
};

export function nextForClassical(cls, sub, info = {}) {
  switch (cls) {
    case 'mono':
      if (sub === 'caesar' && Number.isInteger(info.shift)) return [{ kind: 'op', id: 'caesar', params: { shift: (26 - info.shift) % 26 } }, { kind: 'op', id: 'caesar_bruteforce' }];
      if (sub === 'rot13') return [{ kind: 'op', id: 'rot13' }];
      if (sub === 'atbash') return [{ kind: 'op', id: info.polish ? 'atbash_polish' : 'atbash' }];
      if (sub === 'affine' && info.a) return [{ kind: 'op', id: 'affine_decode', params: { a: info.a, b: info.b } }];
      if (sub === 'polybius') return [{ kind: 'op', id: 'polybius_decode' }, { kind: 'view', id: 'substitution' }];
      return [{ kind: 'view', id: 'substitution' }, { kind: 'op', id: 'solve_substitution' }];
    case 'transposition': return [{ kind: 'op', id: 'detect_transposition_period' }];
    case 'periodic': return [{ kind: 'op', id: 'solve_vigenere' }];
    case 'autokey': return [{ kind: 'op', id: 'autokey_decode' }, { kind: 'op', id: 'runningkey_decode' }];
    case 'digraphic': return [{ kind: 'op', id: sub === 'hill' ? 'hill_decode' : 'playfair_decode' }, { kind: 'op', id: 'foursquare_decode' }];
    case 'fractionating':
      if (sub === 'adfgx' || sub === 'adfgvx') return [{ kind: 'op', id: 'adfgx_decode' }];
      if (sub === 'trifid') return [{ kind: 'op', id: 'trifid_decode' }];
      if (sub === 'nihilist') return [{ kind: 'op', id: 'nihilist_decode' }];
      return [{ kind: 'op', id: 'bifid_decode' }, { kind: 'op', id: 'fractionated_morse_decode' }];
    case 'homophonic': return [{ kind: 'view', id: 'substitution' }, { kind: 'op', id: 'solve_homophonic' }];
    default: return [];
  }
}

export function nextLabel(n) {
  if (!n) return '';
  return OP_LABEL[n.id] || n.id;
}
