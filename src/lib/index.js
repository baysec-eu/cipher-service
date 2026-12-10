import { encoders } from './encoders.js';
import { decoders } from './decoders.js';
import { decodeJsFromCharCode } from './decoder/decodeJsFromCharCode.js';
import { ciphers } from './ciphers.js';
import { hashes } from './hashes.js';
import { magic } from './magic.js';
import { analysis } from './analysis.js';
const { detectInputReport, cryptoDetectReport } = lazyModule(() => import('./analysis/detect.js'), 'the input detector');
const { opSolveSubstitution, opCaesarBruteForce, opSolveVigenere, opAutoSolve, opDetectCipherType, substitutionEncode, substitutionDecode, charSubstituteEncode, charSubstituteInverse, opDetectTranspositionPeriod, opUntransposeGrid, opTransposeGrid, keyedVigenereKryptosEncrypt, keyedVigenereKryptosDecrypt, opKryptosK1, opKryptosK2 } = lazyModule(() => import('./analysis/cryptanalysis.js'), 'the cryptanalysis tools');
const { opSolveHomophonic } = lazyModule(() => import('./analysis/homophonic.js'), 'the homophonic solver');
import { datetime } from './datetime.js';
import { networking } from './networking.js';
import { parseIPv4 as npParseIPv4, parseIPv6 as npParseIPv6, changeIpFormat as npChangeIpFormat, parseIpRangeCidr as npParseIpRangeCidr, groupIps as npGroupIps, parseUri as npParseUri, parseEthernet as npParseEthernet, parseIPv4Packet as npParseIPv4Packet, parseTcp as npParseTcp, parseUdp as npParseUdp, ja3 as npJa3, ja3s as npJa3s, ja4 as npJa4, ja4s as npJa4s, hassh as npHassh, hasshServer as npHasshServer } from './networking/netparse.js';
import { crypto } from './crypto.js';
import { CryptoAPI, CryptoAPIClient } from './api.js';
import RecipeManager from './recipes.js';
import * as bitwise from './bitwise.js';
import { DataCircuit } from './circuit.js';
import { SequenceController } from './sequencing.js';
import { DualViewManager } from './dualview.js';
import * as compression from './compression.js';
import { compressZstd, decompressZstd } from './compression/zstd.js';
import { zipCreate, unzipList, unzipExtract, tarCreate, tarList, tarExtract, gzipInfo } from './compression/archives.js';
const { pgpGenerateKeypair, pgpEncrypt, pgpDecrypt, pgpSign, pgpVerify, pgpParseKey } = lazyModule(() => import('./security/pgp.js'), 'the PGP tools');
import { blockCipherEncrypt, blockCipherDecrypt } from './cipher/blockciphers/index.js';
import * as dataformat from './dataformat.js';
import * as extraction from './extraction.js';
import { variableOperations, sinkOperations, VariableManager } from './variables.js';
import { unicodeOperations } from './unicode.js';
import { internationalCiphers, POLISH_ALPHABET, GERMAN_ALPHABET, FRENCH_ALPHABET, SPANISH_ALPHABET, TURKISH_ALPHABET, CYRILLIC_ALPHABET, GREEK_ALPHABET } from './alphabets.js';
import { mathUnicodeChrEncode } from './encoder/mathUnicodeChrEncode.js';
import { mathUnicodeLettersEncode } from './encoder/mathUnicodeLettersEncode.js';
import { decodeMathUnicodeLetters } from './decoder/decodeMathUnicodeLetters.js';
import { decodeMathUnicodeChr } from './decoder/decodeMathUnicodeChr.js';
import { jsMinify, jsBeautify } from './dataformat/jsMinifier.js';

// Import new operations - simple functions
import { encodeXxd } from './encoder/encodeXxd.js';
import { parseHexdump, decodeXxd } from './decoder/decodeXxd.js';
import { generateString, findPatternOffset } from './generators/generateString.js';

// Import advanced AES operations with KDF support
import {
  generateAesKey, generateAesKeyFromPassword
} from './cipher/aesAdvanced.js';

// Import enhanced envelope operations
import {
  enhancedEnvelopeEncrypt, enhancedEnvelopeDecrypt
} from './cipher/aesEnhanced.js';

// Import unified crypto operations
import { 
  aesTransform, 
  desTransform, 
  blowfishTransform, 
  rc4Transform, 
  rsaTransform,
  xorTransform 
} from './crypto/unifiedCrypto.js';

// Import bitwise operations
import {
  xorBitwise, andBitwise, orBitwise, notBitwise,
  shiftLeft, shiftRight,
  rotateLeft, rotateRight, xorBruteForce
} from './arithmetic/bitOperations.js';

// Import archive password cracking
import { crack7zPassword, crackZipPassword, crackPdfPassword } from './passwordCracking/archivePasswords.js';
import { crackHash } from './passwordCracking/hashCrackOp.js';

// Import crypto/binary PRIMITIVE construction kit (compose your own cipher)
import { gf_mul, gf_inverse, gf_add, gf_pow } from './primitives/gf.js';
import {
  aes_sbox, aes_inv_sbox, aes_subbytes, aes_inv_subbytes,
  aes_shiftrows, aes_inv_shiftrows, aes_mixcolumns, aes_inv_mixcolumns,
  aes_addroundkey, aes_key_expansion, aes_round_key,
  aes_block_encrypt_from_primitives, aes_block_decrypt_from_primitives,
  sub_bytes, inv_sub_bytes, permute_bytes, permute_bytes_inverse,
  permute_bits, permute_bits_inverse, p_box, xor_blocks,
  feistel_round, feistel_round_inverse, split_blocks, join_blocks,
  pad_pkcs7, unpad_pkcs7, pad_iso7816, unpad_iso7816,
  pad_zero, unpad_zero, pad_ansix923, unpad_ansix923,
  sbox_generate, shift_rows, shift_rows_inverse, mix_columns, mix_columns_inverse,
  linear_layer, linear_layer_inverse, swap_halves, add_mod, sub_mod,
  round_constant, rotate_bytes_left, rotate_bytes_right, lfsr_step
} from './primitives/blockPrimitives.js';
import {
  bit_reverse, nibble_swap, byte_reverse, rotate_bits_left, rotate_bits_right,
  popcount, parity, gray_encode, gray_decode, bytes_to_bits, bits_to_bytes,
  pack_bits, unpack_bits, interleave, deinterleave, bitwise_concat
} from './primitives/binaryPrimitives.js';

// Import text analysis operations
import { characterCount, wordCount } from './textAnalysis.js';

// Import KDF functions from dedicated modules
import { hkdfDeriveHex as hkdfDerive } from './kdf/hkdf.js';
import { pbkdf2DeriveHex as pbkdf2Derive } from './kdf/pbkdf2.js';
import { scryptDeriveHex as scryptDerive } from './kdf/scrypt.js';
import { argon2DeriveHex as argon2Derive } from './kdf/argon2.js';
import { stegEmbedImage, stegExtractImage, stegAnalyzeCapacity, stegEmbedAudio, stegExtractAudio } from './steganography/mediaOps.js';
import { stegFileEmbed, stegFileExtract } from './steganography/appendedData.js';
const { chunkInspect, pngFixDimensions, riffWavInspect, imageEnhance, errorLevelAnalysis, whitespaceStegoEncode, whitespaceStegoDecode, dtmfDecode, morseAudioDecode } = lazyModule(() => import('./steganography/stegFormats.js'), 'the steganography format tools');
const { audioSpectrogram, imageDFT, chiSquareAttack, rsAnalysis, samplePairAnalysis, stegoDetect, audioLSBChi, colorHistogram } = lazyModule(() => import('./steganography/steganalysis.js'), 'the steganalysis tools');
import { planeFilter, planeBrowser, colorFilters, xorMask, andMask, imageCombine, lsbExtractOrdered, zstegBrute } from './steganography/stegFilters.js';
const { exifExtract, exifRemove, qrGenerate, qrParse, ssdeep: ssdeepHash, ssdeepCompare, carveFiles, bitPlaneView, stringsExtract, entropyMap } = lazyModule(() => import('./forensics/forensicsOps.js'), 'the forensics tools');
// Executable / malware binary analysis (binary_analysis category)
import { EXTENSION_OPS } from './extensionOps.js';
const { peParse, elfParse, machoParse, imphash: peImphash, richHeaderHash, binaryCapabilities, detectCompilerPacker, extractPdbPath, yaraGenerate } = lazyModule(() => import('./binary/binaryAnalysis.js'), 'the binary analysis tools');

// Import enhanced cryptographic functions
import {
  chaCha20Poly1305Encrypt, chaCha20Poly1305Decrypt,
  xChaCha20Poly1305Encrypt, xChaCha20Poly1305Decrypt,
  ecdsaSign, ecdhKeyAgreement,
  aesKeyWrap, aesKeyUnwrap,
  aesSivEncrypt, aesSivDecrypt,
  aesGcmSivEncrypt, aesGcmSivDecrypt,
  analyzeEntropy, analyzeKeyStrength
} from './cryptoEnhanced.js';

// Import simple conversion functions
import {
  stringToNumber, hexToNumber, numberToHex, numberToBase,
  baseToNumber, extractNumber, hexToAscii, asciiToHex,
  binaryToDecimal, binaryToHex, hexToBinary, numberToEncodings
} from './conversions.js';
import { decodePowershellEncodedCommand } from './decoder/decodePowershellEncodedCommand.js';
import { encodePowershellEncodedCommand } from './encoder/encodePowershellEncodedCommand.js';

// Import ADD/SUB bitwise operations
import { bitwiseADD, bitwiseSUB } from './bitwise.js';

// Import new operations - security, language, flow control
import { defangUrl, refangUrl, defangIp, refangIp } from './security/defang.js';
import {
  jwtDecode, jwtSign, jwtVerify,
  jwtAttackNone, jwtAttackAlgConfusion, jwtAttackKidInjection,
  jwtAttackJwkInjection, jwtCrackSecret, jwtTamperClaims,
  jwtAttackJkuX5u, jwtAttackPsychicSignature, jwtAttackCrit,
  jwtAttackDuplicateKeys, jwtAttackKidSql
} from './security/jwt.js';
import { generateTOTP, generateHOTP, totpOperation, hotpOperation } from './security/totp.js';
import { verifyPasswordHash } from './passwordCracking/verifyPasswordHash.js';
import { generateUUID } from './security/uuid.js';
import { morseEncode, morseDecode } from './encoder/morseCode.js';
import { brailleEncode, brailleDecode } from './encoder/braille.js';
import { natoEncode, natoDecode } from './encoder/natoPhonetic.js';
import { tapEncode, tapDecode } from './encoder/tapCode.js';
import { quotedPrintableEncode, quotedPrintableDecode } from './encoder/quotedPrintable.js';
import { fork, merge, comment, reverse as reverseStr, take, drop, head, tail, filter, sort, unique } from './flowcontrol.js';
import { crc32 as hashCrc32, crc16, crc8 } from './hashing/crc.js';
import { crc as crcParametric } from './hashing/crcCatalogue.js';
import { streebog256, streebog512, gost_magma_encrypt, gost_magma_decrypt, kuznyechik_encrypt, kuznyechik_decrypt } from './hashing/gost.js';
import { dateTranslate, dateDelta, dateDiff, parseUnixPermissions, parseOid, oidEncode, oidDecode, setOps, statistics } from './utils/miscOps.js';
import { hashShake128, hashShake256 } from './hashing/shake.js';
import { hashSha224, hashSha512_224, hashSha512_256 } from './hashing/sha2extra.js';
import { hashSm3 } from './hashing/sm3.js';
import { xxh32, xxh64 } from './hashing/xxhash.js';
import { murmur3_x86_32 } from './hashing/murmur.js';
// MAC suite (NIST SP 800-185, RFC 8439/4493, GMAC, SipHash) + HMAC completeness
import {
  kmac128 as macKmac128, kmac256 as macKmac256,
  cshake128 as macCshake128, cshake256 as macCshake256,
  tuplehash128 as macTuplehash128, tuplehash256 as macTuplehash256,
  parallelhash128 as macParallelhash128, parallelhash256 as macParallelhash256,
  poly1305Mac as macPoly1305, aesCmac as macAesCmac, gmac as macGmac, siphash24 as macSiphash24,
  hmacSha224 as macHmacSha224, hmacSha384 as macHmacSha384, hmacSha3_256 as macHmacSha3_256
} from './mac/macs.js';
// Whirlpool / Tiger hash digests
import { hashWhirlpool } from './hashing/whirlpool.js';
import { hashTiger, hashTiger2 } from './hashing/tiger.js';
import { djangoPbkdf2Sha256, phpassHash, phpassVerify, phpBcrypt } from './hashing/passwordFormats.js';
import { identifyHash } from './hashing/identifyHash.js';

// Coreutils-style text processing suite (full sort/uniq + comm/column/shuf/seq/...)
import {
  sortLines, uniqLines, sortUniq, comm, column, shuf, seq, fmt, pr, tsort,
  splitChunks, csplit, od, basename, dirname, numfmtToHuman, numfmtFromHuman, factor
} from './utils/coreutils.js';

// PRNG / RNG operations
import { generateRandomBytes, generateRandomInt, mersenneTwister, lcg, xorshift128plus, hmacDrbg } from './generators/prng.js';

// String / Text operations (linux-style)
import {
  findReplace, removeWhitespace, removeNullBytes, removeNonPrintable,
  padString, truncate, countOccurrences, splitString, substring,
  repeatString, toUpperCase, toLowerCase, toTitleCase, toCamelCase,
  toSnakeCase, toKebabCase, addLineNumbers, removeLineNumbers,
  escapeString, unescapeString, swapEndianness, detectFileType,
  luhnCheck, adler32, fletcher16, hammingDistance, frequencyAnalysis,
  calculateEntropy, diffStrings
} from './utils/stringOps.js';

import {
  grepLines, sed, cut, tr, wc, awk, tac, rev, paste, fold,
  expandTabs, unexpandTabs, nl, colrm, regexExtract,
  squeezeBlankLines, stripWhitespace, joinLines, prependLines, appendLines
} from './utils/textOps.js';

// Shellcode operations
import {
  shellcodeToFormat, shellcodeBadChars, shellcodeXorEncode,
  generateNopSled, shellcodeAnalyze, shellcodeAlphanumEncode,
  shellcodeStrings, shellcodePattern, shellcodePatternOffset
} from './security/shellcode.js';

// Web pentester tools
import {
  xssPayloadEncode, sqliPayloadEncode, cmdInjectionEncode,
  parseHttpHeaders, parseCookies, parseUrl,
  ssrfPayloadGenerate, reverseShellGenerate,
  generateCsrfToken, httpBasicAuthEncode, httpBasicAuthDecode,
  cookieDecode, cookieEncode
} from './security/webpentest.js';

// XML/JSON pentesting
import {
  xxePayloadGenerate, xpathInjectionEncode, xmlCdataWrap,
  soapEnvelopeWrap, xmlBombGenerate, svgXssGenerate,
  jsonPathExtract, jsonFlatten, jsonUnflatten,
  jsonToQueryString, queryStringToJson, jsonpCallbackWrap,
  prototypePollutionPayloads, sstiPayloadEncode, xmlEntityEncode
} from './security/xmlpentest.js';

// Query / extract operations (JSONPath, JSONata, XPath, CSS select)
const { jsonpathQuery, jqQuery, jsonKeys, jsonValues, xpathQuery, cssSelect } = lazyModule(() => import('./query/queryOps.js'), 'the query tools');

// GraphQL pentesting
import {
  graphqlIntrospection, graphqlTypeProbe, graphqlFieldSuggestion,
  graphqlInjectionPayloads, graphqlBypasses
} from './security/graphqlpentest.js';

// SHA3, Keccak, BLAKE2, BLAKE3, RIPEMD-160
import {
  hashSha3_224, hashSha3_256, hashSha3_384, hashSha3_512,
  hashKeccak224, hashKeccak256, hashKeccak384, hashKeccak512,
  hashBlake2b, hashBlake2s, hashBlake3, hashRipemd160
} from './hashing/sha3hashes.js';

// Salsa20 / XSalsa20
import { salsa20Encrypt, salsa20Decrypt, xsalsa20Encrypt, xsalsa20Decrypt } from './cipher/salsa20.js';
import { verifySignatureGeneric } from './cipher/genericVerify.js';
import { sshToPem, pemToSsh } from './security/sshConvert.js';
// Modern elliptic-curve signatures + key agreement + classic DH (ecc_modern)
import {
  ed25519_keygen, ed25519_sign, ed25519_verify,
  ed448_keygen, ed448_sign, ed448_verify,
  x25519_keygen, x25519_derive,
  x448_keygen, x448_derive,
  dh_generate, dh_derive
} from './cipher/curves.js';
const { mlkem_keygen, mlkem_encapsulate, mlkem_decapsulate, mldsa_keygen, mldsa_sign, mldsa_verify, slhdsa_keygen, slhdsa_sign, slhdsa_verify, falcon_keygen, falcon_sign, falcon_verify } = lazyModule(() => import('./cipher/postquantum.js'), 'the post-quantum tools');
// Signature + RSA scheme variants (signatures)
import {
  rsa_pss_sign, rsa_pss_verify,
  rsa_oaep_encrypt, rsa_oaep_decrypt,
  rsa_pkcs1v15_sign, rsa_pkcs1v15_verify,
  rsa_pkcs1v15_encrypt, rsa_pkcs1v15_decrypt,
  ed25519ph_sign, ed25519ph_verify,
  ed25519ctx_sign, ed25519ctx_verify,
  ed448ph_sign, ed448ph_verify,
  lms_verify
} from './cipher/sigVariants.js';
import {
  hybrid_kem_keygen, hybrid_kem_encapsulate, hybrid_kem_decapsulate,
  tls_group_parse, cnsa_check
} from './cipher/pqhybrid.js';
import {
  vsSmuggleEncode, vsSmuggleDecode,
  unicodeTagsEncode, unicodeTagsDecode,
  zeroWidthEncode, zeroWidthDecode,
  bidiTrojanDetect, confusablesDetect, unicodeStegoDetect
} from './security/unicodeStego.js';

// Datetime operations (were implemented but not registered)
import {
  fromUnixTimestamp, toUnixTimestamp,
  fromWindowsFiletime, toWindowsFiletime,
  parseDateFormats, calculateDuration, generateTimestamps
} from './datetime.js';

// Punycode (IDN) encode/decode
import { punycodeEncode, punycodeDecode } from './encoder/punycodeEncode.js';

// Phishing assessment tools
import { domainFuzz, homoglyphDomain, parseEmailHeaders } from './security/phishing.js';
import {
  pemToDer, derToPem, jwkToPem, pemToJwk,
  x509Parse, csrParse, rsaKeyParse, ecKeyParse
} from './security/keyformats.js';
import { javaSerializedMarker, pythonPicklePayload, phpSerialized, phpUnserializeParse, jndiLog4shell } from './security/deserialization.js';
import { ldapInjectionEncode, nosqlInjection, xincludePayload, cspAnalyzer, corsAnalyzer } from './security/injections.js';
// Crypto attack / misuse toolkit (crypto_attacks)
import { hashLengthExtension } from './attacks/lengthExtension.js';
import { ecbDetect, cbcBitflip, paddingOracleSim } from './attacks/blockOracles.js';
import { rsaAttacks } from './attacks/rsaAttacks.js';
import { loadRsaKey, rsaToPem, fingerprint, parseKeys } from './crypto/keyLoader.js';
import { resolveParamValue, hasOwnDefault, isParamVisible as paramVisible, paramDefault } from './paramSchema.js';
// explicit 0 is a value: only absent / empty / non-numeric falls back
const orD = (v, d) => (v === undefined || v === null || v === '' ? d : v);
const intOrD = (v, d) => { const n = parseInt(v, 10); return Number.isNaN(n) ? d : n; };
// Empty -> default d; an explicit value below `min` (e.g. 0) is an error naming
// the field instead of silently running as the default.
const minIntOrD = (v, d, label, min = 1) => {
  const n = parseInt(v, 10);
  if (Number.isNaN(n)) return d;
  if (n < min) throw new Error(`${label} must be at least ${min} (got ${n})`);
  return n;
};
import { bytesUnlessDefault, hexStrictUnlessOther } from './crypto/paramBytes.js';
import { ecdsaSign as ecdsaSignNoble, ecdsaVerify as ecdsaVerifyNoble, ecdhKeyAgreement as ecdhNoble, ecKeygen as ecKeygenNoble } from './cipher/ecdsa.js';

// MAC key bytes per the key-format select. 'text' / 'auto' keep the string
// (the op's own handling, unchanged); an attached file (data: URL) is always raw bytes.
function macKeyBytes(key, fmt, dflt) {
  const v = key == null ? '' : key;
  if (v instanceof Uint8Array) return v;
  const s = String(v);
  const du = /^data:([^,]*?);base64,(.*)$/s.exec(s.trim());
  const b64 = (t) => { const bin = atob(t.replace(/\s+/g, '')); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; };
  if (du) return b64(du[2]);
  const f = String(fmt || dflt || 'text').toLowerCase();
  if (f === 'hex') {
    const c = s.replace(/^0x/i, '').replace(/[\s:]/g, '');
    if (c.length % 2 || /[^0-9a-f]/i.test(c)) throw new Error('MAC key is not valid hex (Key format = hex)');
    const o = new Uint8Array(c.length / 2); for (let i = 0; i < o.length; i++) o[i] = parseInt(c.substr(i * 2, 2), 16); return o;
  }
  if (f === 'base64' || f === 'file') {
    try { return b64(s.replace(/-/g, '+').replace(/_/g, '/')); } catch { throw new Error('MAC key is not valid base64 (Key format = base64)'); }
  }
  return s;
}

// RSA Attack Suite: the modulus field also accepts a public key (any form the
// shared loader reads); n and, when empty, e are taken from it.
function keyToNE(rsaN, rsaE) {
  const v = String(rsaN == null ? '' : rsaN).trim();
  if (!v || /^(0x)?[0-9a-f\s_]+$/i.test(v)) return [rsaN, rsaE];
  const k = parseKeys(v).keys.find((x) => x.kind === 'RSA');
  if (!k) return [rsaN, rsaE];
  return [k.n.toString(), rsaE && String(rsaE).trim() ? rsaE : k.e.toString()];
}

// Wrap an operation whose RSA key argument must be a standard SPKI / PKCS#8 PEM
// (the WebCrypto-based helpers in crypto.js): any key form the shared loader
// accepts is converted first, so the same key field works everywhere.
function withRsaPem(fn, need) {
  return async (input, key, ...rest) => {
    const k = await loadRsaKey(key, { need });
    return fn(input, rsaToPem(k), ...rest);
  };
}
import { ecdsaNonceReuse } from './attacks/ecdsaAttacks.js';
import { xorKeySearch, xorCribDrag } from './attacks/xorAttacks.js';
import { bytesSlice, bytesConcat } from './util/bytesOps.js';
// Malware formats + legacy ciphers (additive)
import { vbeDecode, vbeEncode, flaskSessionDecode, flaskSessionVerify } from './security/msDecoders.js';
import { protobufDecodeRaw, varintEncode, varintDecode } from './dataformat/protobuf.js';
import { teaEncrypt, teaDecrypt, xteaEncrypt, xteaDecrypt, xxteaEncrypt, xxteaDecrypt } from './cipher/tea.js';
import { deriveEvpKey } from './kdf/evpBytesToKey.js';
import { opensslEncEncrypt, opensslEncDecrypt } from './crypto/opensslEnc.js';
import { blake2bKeyed, blake2sKeyed, blake3Keyed, blake3DeriveKey } from './hashing/blakeKeyed.js';
import { decodePowershellCharArray } from './decoder/decodePowershellCharArray.js';

// Classical/CTF ciphers + encodings (ctf area) - new, additive
import { chaocipherEncode, chaocipherDecode } from './cipher/chaocipher.js';
import { vicEncode, vicDecode, vicKeygen } from './cipher/vicCipher.js';
import { hillNEncode, hillNDecode, hillKnownPlaintext } from './cipher/hillN.js';
import {
  fractionatedMorseEncode, fractionatedMorseDecode,
  morbitEncode, morbitDecode, polluxEncode, polluxDecode
} from './cipher/fractionatedMorse.js';
import {
  keyboardLayoutConvert, keyboardRowShiftEncode, keyboardRowShiftDecode
} from './cipher/keyboardShift.js';
import { t9Encode, t9Decode } from './cipher/t9.js';
import { bookCipherEncode, bookCipherDecode } from './cipher/bookCipher.js';
import {
  baseAnythingEncode, baseAnythingDecode,
  base45Encode, base45Decode, z85Encode, z85Decode
} from './cipher/baseAnything.js';
import { brainfuckDecode, ookDecode, brainfuckEncode, ookEncode } from './esolang/brainfuck.js';
import { jsfuckDecode, aaencodeDecode, jjencodeDecode } from './esolang/jsObfuscation.js';
// Recipe data path: typed values, input adapter, result normaliser, engine.
import { isBytesValue, adaptInput, adaptParamBytes, runSteps, valueToLegacyString, stepLabel } from './pipeline/pipeline.js';
import { bytesToMediaCarrier } from './pipeline/mediaCarrier.js';
import { runtime } from './pipeline/runtimeRef.js';
import { lazyModule } from './lazyModule.js';

// Operation definitions with metadata
export const operations = [
  // Base encoders
  { id: 'url_encode', name: 'URL Encode (ASCII)', type: 'encode', category: 'base', func: encoders.base.urlencodeAscii },
  { id: 'xml_encode', name: 'XML Encode', type: 'encode', category: 'base', func: encoders.base.xmlEncode },
  { id: 'base64_encode', name: 'Base64 Encode', type: 'encode', category: 'base', func: encoders.base.encodeBase64 },
  { id: 'base64_url_encode', name: 'Base64 URL Encode', type: 'encode', category: 'base', func: encoders.base.encodeBase64Url },
  { id: 'hex_encode', name: 'Hex Encode', type: 'encode', category: 'base', func: encoders.base.encodeHex },
  { id: 'ascii_hex_encode', name: 'ASCII Hex Encode', type: 'encode', category: 'base', func: encoders.base.encodeAsciiHex },
  { id: 'octal_encode', name: 'Octal Encode', type: 'encode', category: 'base', func: encoders.base.encodeOctal },
  { id: 'binary_encode', name: 'Binary Encode', type: 'encode', category: 'base', func: encoders.base.encodeBinary },
  { id: 'base32_encode', name: 'Base32 Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase32 },
  
  // Extended Base Encodings
  { id: 'base16_encode', name: 'Base16 Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase16 },
  { id: 'base32_hex_encode', name: 'Base32 Hex Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase32Hex },
  { id: 'base32_z_encode', name: 'Base32 Z-Base Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase32Z },
  { id: 'base36_encode', name: 'Base36 Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase36 },
  { id: 'base58_encode', name: 'Base58 Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase58 },
  { id: 'base62_encode', name: 'Base62 Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase62 },
  { id: 'base64_safe_encode', name: 'Base64 URL Safe', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase64Safe },
  { id: 'base64_no_padding', name: 'Base64 No Padding', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase64NoPadding },
  { id: 'base91_encode', name: 'Base91 Encode', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBase91 },
  { id: 'basex_encode', name: 'BaseX (Custom)', type: 'encode', category: 'base_extended', func: encoders.base_extended.encodeBaseX, params: ['alphabet'] },
  
  // Binary variants
  { id: 'binary_spaced', name: 'Binary (Spaced)', type: 'encode', category: 'binary', func: encoders.binary.encodeBinarySpaced },
  { id: 'binary_packed', name: 'Binary (Packed)', type: 'encode', category: 'binary', func: encoders.binary.encodeBinaryPacked },
  
  // Decimal encoding
  { id: 'decimal_encode', name: 'Decimal (Spaced)', type: 'encode', category: 'decimal', func: encoders.decimal.encodeDecimal },
  { id: 'decimal_packed', name: 'Decimal (Comma)', type: 'encode', category: 'decimal', func: encoders.decimal.encodeDecimalPacked },
  
  // Serialization formats
  { id: 'ascii85_encode', name: 'ASCII85 Encode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeAscii85 },
  { id: 'uuencode', name: 'UUencode', type: 'encode', category: 'serialization', func: encoders.serialization.uuencode },
  { id: 'yencode', name: 'yEnc Encode', type: 'encode', category: 'serialization', func: encoders.serialization.yEncodeText },
  { id: 'asn1_der_encode', name: 'ASN.1 DER Encode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeAsn1Der },
  { id: 'bencode_encode', name: 'Bencode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeBencode },
  { id: 'messagepack_encode', name: 'MessagePack', type: 'encode', category: 'serialization', func: encoders.serialization.encodeMessagePack },
  { id: 'cbor_encode', name: 'CBOR Encode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeCbor },
  { id: 'plist_encode', name: 'Property List (XML)', type: 'encode', category: 'serialization', func: encoders.serialization.encodePlist },
  { id: 'bson_encode', name: 'BSON Encode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeBson },
  { id: 'amf0_encode', name: 'AMF0 Encode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeAmf0 },
  { id: 'amf3_encode', name: 'AMF3 Encode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeAmf3 },
  { id: 'avro_encode', name: 'Avro Encode', type: 'encode', category: 'serialization', func: encoders.serialization.encodeAvro },
  
  // Ciphers
  { id: 'rot13', name: 'ROT13', type: 'cipher', category: 'cipher', func: encoders.base.rot13 },
  { id: 'caesar', name: 'Caesar Cipher', type: 'cipher', category: 'cipher', func: encoders.base.caesar, params: ['shift'] },
  { id: 'xor', name: 'XOR Cipher', type: 'cipher', category: 'cipher', func: (input, key, keyFormat, outputFormat) => 
    xorTransform(input, { key, keyFormat, outputFormat }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'vigenere_encode', name: 'Vigenère Encode', type: 'cipher', category: 'cipher', func: ciphers.vigenereEncode, params: ['keyStr'] },
  { id: 'vigenere_decode', name: 'Vigenère Decode', type: 'cipher', category: 'cipher', func: ciphers.vigenereDecode, params: ['keyStr'] },
  { id: 'atbash', name: 'Atbash Cipher', type: 'cipher', category: 'cipher', func: ciphers.atbashCipher },
  { id: 'affine_encode', name: 'Affine Cipher Encode', type: 'cipher', category: 'cipher', func: ciphers.affineCipherEncode, params: ['a', 'b'] },
  { id: 'affine_decode', name: 'Affine Cipher Decode', type: 'cipher', category: 'cipher', func: ciphers.affineCipherDecode, params: ['a', 'b'] },
  { id: 'playfair_encode', name: 'Playfair Encode', type: 'cipher', category: 'cipher', func: ciphers.playfairEncode, params: ['keyStr'] },
  { id: 'playfair_decode', name: 'Playfair Decode', type: 'cipher', category: 'cipher', func: ciphers.playfairDecode, params: ['keyStr'] },
  { id: 'railfence_encode', name: 'Rail Fence Encode', type: 'cipher', category: 'cipher', func: ciphers.railFenceEncode, params: ['rails'] },
  { id: 'railfence_decode', name: 'Rail Fence Decode', type: 'cipher', category: 'cipher', func: ciphers.railFenceDecode, params: ['rails'] },
  { id: 'beaufort', name: 'Beaufort Cipher', type: 'cipher', category: 'cipher', func: ciphers.beaufortCipher, params: ['keyStr'] },
  { id: 'foursquare_encode', name: 'Four Square Encode', type: 'cipher', category: 'cipher', func: ciphers.fourSquareEncode, params: ['keyStr1', 'keyStr2'] },
  { id: 'foursquare_decode', name: 'Four Square Decode', type: 'cipher', category: 'cipher', func: ciphers.fourSquareDecode, params: ['keyStr1', 'keyStr2'] },
  { id: 'bacon_encode', name: 'Bacon Cipher Encode', type: 'cipher', category: 'cipher', func: ciphers.baconEncode },
  { id: 'bacon_decode', name: 'Bacon Cipher Decode', type: 'cipher', category: 'cipher', func: ciphers.baconDecode },
  { id: 'a1z26_encode', name: 'A1Z26 Encode', type: 'cipher', category: 'cipher', func: ciphers.a1z26Encode },
  { id: 'a1z26_decode', name: 'A1Z26 Decode', type: 'cipher', category: 'cipher', func: ciphers.a1z26Decode },
  { id: 'bifid_encode', name: 'Bifid Cipher Encode', type: 'cipher', category: 'cipher', func: ciphers.bifidEncode, params: ['keyStr', 'period'] },
  { id: 'bifid_decode', name: 'Bifid Cipher Decode', type: 'cipher', category: 'cipher', func: decoders.ciphers.bifidDecode, params: ['keyStr', 'period'] },
  { id: 'rot47', name: 'ROT47', type: 'cipher', category: 'cipher', func: ciphers.rot47 },

  // Added classical ciphers
  { id: 'hill_encode', name: 'Hill Cipher Encode (2x2)', type: 'cipher', category: 'cipher', func: ciphers.hillEncode, params: ['keyStr'] },
  { id: 'hill_decode', name: 'Hill Cipher Decode (2x2)', type: 'cipher', category: 'cipher', func: ciphers.hillDecode, params: ['keyStr'] },
  { id: 'columnar_encode', name: 'Columnar Transposition Encode', type: 'cipher', category: 'cipher', func: ciphers.columnarEncode, params: ['keyStr'] },
  { id: 'columnar_decode', name: 'Columnar Transposition Decode', type: 'cipher', category: 'cipher', func: ciphers.columnarDecode, params: ['keyStr'] },
  { id: 'scytale_encode', name: 'Scytale Encode', type: 'cipher', category: 'cipher', func: ciphers.scytaleEncode, params: ['rails'] },
  { id: 'scytale_decode', name: 'Scytale Decode', type: 'cipher', category: 'cipher', func: ciphers.scytaleDecode, params: ['rails'] },
  { id: 'adfgx_encode', name: 'ADFGX Encode', type: 'cipher', category: 'cipher', func: ciphers.adfgxEncode, params: ['keyStr', 'keyStr2'] },
  { id: 'adfgx_decode', name: 'ADFGX Decode', type: 'cipher', category: 'cipher', func: ciphers.adfgxDecode, params: ['keyStr', 'keyStr2'] },
  { id: 'autokey_encode', name: 'Autokey Vigenère Encode', type: 'cipher', category: 'cipher', func: ciphers.autokeyEncode, params: ['keyStr'] },
  { id: 'autokey_decode', name: 'Autokey Vigenère Decode', type: 'cipher', category: 'cipher', func: ciphers.autokeyDecode, params: ['keyStr'] },
  { id: 'porta', name: 'Porta Cipher', type: 'cipher', category: 'cipher', func: ciphers.portaCipher, params: ['keyStr'] },
  { id: 'gronsfeld_encode', name: 'Gronsfeld Encode', type: 'cipher', category: 'cipher', func: ciphers.gronsfeldEncode, params: ['keyStr'] },
  { id: 'gronsfeld_decode', name: 'Gronsfeld Decode', type: 'cipher', category: 'cipher', func: ciphers.gronsfeldDecode, params: ['keyStr'] },
  { id: 'polybius_encode', name: 'Polybius Square Encode', type: 'cipher', category: 'cipher', func: ciphers.polybiusEncode, params: ['keyStr'] },
  { id: 'polybius_decode', name: 'Polybius Square Decode', type: 'cipher', category: 'cipher', func: ciphers.polybiusDecode, params: ['keyStr'] },
  { id: 'nihilist_encode', name: 'Nihilist Encode', type: 'cipher', category: 'cipher', func: ciphers.nihilistEncode, params: ['keyStr', 'keyStr2'] },
  { id: 'nihilist_decode', name: 'Nihilist Decode', type: 'cipher', category: 'cipher', func: ciphers.nihilistDecode, params: ['keyStr', 'keyStr2'] },
  { id: 'trifid_encode', name: 'Trifid Cipher Encode', type: 'cipher', category: 'cipher', func: ciphers.trifidEncode, params: ['keyStr', 'period'] },
  { id: 'trifid_decode', name: 'Trifid Cipher Decode', type: 'cipher', category: 'cipher', func: ciphers.trifidDecode, params: ['keyStr', 'period'] },
  { id: 'straddling_encode', name: 'Straddling Checkerboard Encode', type: 'cipher', category: 'cipher', func: ciphers.straddlingEncode, params: ['keyStr', 'blanks'] },
  { id: 'straddling_decode', name: 'Straddling Checkerboard Decode', type: 'cipher', category: 'cipher', func: ciphers.straddlingDecode, params: ['keyStr', 'blanks'] },
  { id: 'runningkey_encode', name: 'Running Key Vigenère Encode', type: 'cipher', category: 'cipher', func: ciphers.runningKeyEncode, params: ['keyStr'] },
  { id: 'runningkey_decode', name: 'Running Key Vigenère Decode', type: 'cipher', category: 'cipher', func: ciphers.runningKeyDecode, params: ['keyStr'] },
  { id: 'enigma', name: 'Enigma Machine', type: 'cipher', category: 'cipher', func: ciphers.enigmaCipher, params: ['rotors', 'reflector', 'rings', 'positions', 'plugboard'] },
  { id: 'xor_multikey_encode', name: 'XOR Multi-Key Encode', type: 'cipher', category: 'cipher', func: ciphers.xorCipherMultiKey, params: ['keyStr'] },
  { id: 'xor_multikey_decode', name: 'XOR Multi-Key Decode', type: 'cipher', category: 'cipher', func: ciphers.xorCipherMultiKeyDecode, params: ['keyStr'] },

  // Classical / CTF ciphers (ctf area) - new, additive
  { id: 'chaocipher_encode', name: 'Chaocipher Encode', type: 'cipher', category: 'cipher', func: chaocipherEncode, params: ['chaoLeft', 'chaoRight'] },
  { id: 'chaocipher_decode', name: 'Chaocipher Decode', type: 'cipher', category: 'cipher', func: chaocipherDecode, params: ['chaoLeft', 'chaoRight'] },
  { id: 'hill3x3_encode', name: 'Hill Cipher Encode (3x3 / NxN)', type: 'cipher', category: 'cipher', func: hillNEncode, params: ['hillKey'] },
  { id: 'hill3x3_decode', name: 'Hill Cipher Decode (3x3 / NxN)', type: 'cipher', category: 'cipher', func: hillNDecode, params: ['hillKey'] },
  { id: 'hill_known_plaintext', name: 'Hill Cipher Known-Plaintext Solver', type: 'analysis', category: 'cipher', func: hillKnownPlaintext, params: ['hillCribCipher', 'hillBlockSize'] },
  { id: 'fractionated_morse_encode', name: 'Fractionated Morse Encode', type: 'cipher', category: 'cipher', func: fractionatedMorseEncode, params: ['morseKey'] },
  { id: 'fractionated_morse_decode', name: 'Fractionated Morse Decode', type: 'cipher', category: 'cipher', func: fractionatedMorseDecode, params: ['morseKey'] },
  { id: 'morbit_encode', name: 'Morbit Encode', type: 'cipher', category: 'cipher', func: morbitEncode, params: ['morbitKey'] },
  { id: 'morbit_decode', name: 'Morbit Decode', type: 'cipher', category: 'cipher', func: morbitDecode, params: ['morbitKey'] },
  { id: 'pollux_encode', name: 'Pollux Encode', type: 'cipher', category: 'cipher', func: polluxEncode, params: ['polluxKey'] },
  { id: 'pollux_decode', name: 'Pollux Decode', type: 'cipher', category: 'cipher', func: polluxDecode, params: ['polluxKey'] },
  { id: 'keyboard_shift', name: 'Keyboard Layout Convert', type: 'cipher', category: 'cipher', func: keyboardLayoutConvert, params: ['fromLayout', 'toLayout'] },
  { id: 'keyboard_rowshift_encode', name: 'Keyboard Row-Shift Encode', type: 'cipher', category: 'cipher', func: keyboardRowShiftEncode, params: ['rowShift'] },
  { id: 'keyboard_rowshift_decode', name: 'Keyboard Row-Shift Decode', type: 'cipher', category: 'cipher', func: keyboardRowShiftDecode, params: ['rowShift'] },
  { id: 't9_encode', name: 'T9 Multi-Tap Encode', type: 'cipher', category: 'cipher', func: t9Encode },
  { id: 't9_decode', name: 'T9 Multi-Tap Decode', type: 'cipher', category: 'cipher', func: t9Decode },
  { id: 'book_cipher_encode', name: 'Book Cipher Encode', type: 'cipher', category: 'cipher', func: bookCipherEncode, params: ['bookKeyText', 'bookIndexForm'] },
  { id: 'book_cipher_decode', name: 'Book Cipher Decode', type: 'cipher', category: 'cipher', func: bookCipherDecode, params: ['bookKeyText', 'bookIndexForm'] },
  { id: 'vic_encode', name: 'VIC Cipher Encode', type: 'cipher', category: 'cipher', func: vicEncode, params: ['vicKeygroup', 'vicDate', 'vicPhrase', 'vicPersonal', 'vicMnemonic'] },
  { id: 'vic_decode', name: 'VIC Cipher Decode', type: 'cipher', category: 'cipher', func: vicDecode, params: ['vicKeygroup', 'vicDate', 'vicPhrase', 'vicPersonal', 'vicMnemonic'] },
  { id: 'vic_keygen', name: 'VIC Cipher Key Schedule', type: 'analysis', category: 'cipher', func: vicKeygen, params: ['vicKeygroup', 'vicPhrase', 'vicPersonal'] },

  // CTF encodings / esolang decoders (ctf_encoding) - new, additive
  { id: 'base_anything_encode', name: 'Base-N Custom Encode', type: 'encode', category: 'ctf_encoding', func: baseAnythingEncode, params: ['baseRadix', 'baseAlphabet'] },
  { id: 'base_anything_decode', name: 'Base-N Custom Decode', type: 'decode', category: 'ctf_encoding', func: baseAnythingDecode, params: ['baseRadix', 'baseAlphabet'] },
  { id: 'base45_encode', name: 'Base45 Encode (RFC 9285)', type: 'encode', category: 'ctf_encoding', func: base45Encode },
  { id: 'base45_decode', name: 'Base45 Decode (RFC 9285)', type: 'decode', category: 'ctf_encoding', func: base45Decode },
  { id: 'z85_encode', name: 'Z85 Encode (ZeroMQ)', type: 'encode', category: 'ctf_encoding', func: z85Encode },
  { id: 'z85_decode', name: 'Z85 Decode (ZeroMQ)', type: 'decode', category: 'ctf_encoding', func: z85Decode },
  { id: 'brainfuck_encode', name: 'Brainfuck Encode', type: 'encode', category: 'ctf_encoding', func: brainfuckEncode },
  { id: 'brainfuck_decode', name: 'Brainfuck Interpret', type: 'decode', category: 'ctf_encoding', func: brainfuckDecode, params: ['bfInput'] },
  { id: 'ook_encode', name: 'Ook! Encode', type: 'encode', category: 'ctf_encoding', func: ookEncode },
  { id: 'ook_decode', name: 'Ook! Interpret', type: 'decode', category: 'ctf_encoding', func: ookDecode, params: ['bfInput'] },
  { id: 'jsfuck_decode', name: 'JSFuck Decode (static, no eval)', type: 'decode', category: 'ctf_encoding', func: jsfuckDecode },
  { id: 'aaencode_decode', name: 'aaencode Decode (static, no eval)', type: 'decode', category: 'ctf_encoding', func: aaencodeDecode },
  { id: 'jjencode_decode', name: 'jjencode Decode (static, no eval)', type: 'decode', category: 'ctf_encoding', func: jjencodeDecode },

  // International ciphers with custom alphabets
  { id: 'caesar_polish', name: 'Caesar (Polish)', type: 'cipher', category: 'international', func: (input, shift = 3) => internationalCiphers.caesarWithAlphabet(input, parseInt(shift), POLISH_ALPHABET), params: ['shift'] },
  { id: 'caesar_german', name: 'Caesar (German)', type: 'cipher', category: 'international', func: (input, shift = 3) => internationalCiphers.caesarWithAlphabet(input, parseInt(shift), GERMAN_ALPHABET), params: ['shift'] },
  { id: 'caesar_french', name: 'Caesar (French)', type: 'cipher', category: 'international', func: (input, shift = 3) => internationalCiphers.caesarWithAlphabet(input, parseInt(shift), FRENCH_ALPHABET), params: ['shift'] },
  { id: 'caesar_spanish', name: 'Caesar (Spanish)', type: 'cipher', category: 'international', func: (input, shift = 3) => internationalCiphers.caesarWithAlphabet(input, parseInt(shift), SPANISH_ALPHABET), params: ['shift'] },
  { id: 'caesar_turkish', name: 'Caesar (Turkish)', type: 'cipher', category: 'international', func: (input, shift = 3) => internationalCiphers.caesarWithAlphabet(input, parseInt(shift), TURKISH_ALPHABET), params: ['shift'] },
  { id: 'caesar_cyrillic', name: 'Caesar (Cyrillic)', type: 'cipher', category: 'international', func: (input, shift = 3) => internationalCiphers.caesarWithAlphabet(input, parseInt(shift), CYRILLIC_ALPHABET), params: ['shift'] },
  { id: 'caesar_greek', name: 'Caesar (Greek)', type: 'cipher', category: 'international', func: (input, shift = 3) => internationalCiphers.caesarWithAlphabet(input, parseInt(shift), GREEK_ALPHABET), params: ['shift'] },
  
  { id: 'rot_polish', name: 'ROT16 (Polish)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.rotNWithAlphabet(input, null, POLISH_ALPHABET) },
  { id: 'rot_german', name: 'ROT15 (German)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.rotNWithAlphabet(input, null, GERMAN_ALPHABET) },
  { id: 'rot_spanish', name: 'ROT13 (Spanish)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.rotNWithAlphabet(input, null, SPANISH_ALPHABET) },
  { id: 'rot_turkish', name: 'ROT14 (Turkish)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.rotNWithAlphabet(input, null, TURKISH_ALPHABET) },
  { id: 'rot_cyrillic', name: 'ROT16 (Cyrillic)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.rotNWithAlphabet(input, null, CYRILLIC_ALPHABET) },
  { id: 'rot_greek', name: 'ROT12 (Greek)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.rotNWithAlphabet(input, null, GREEK_ALPHABET) },
  
  { id: 'atbash_polish', name: 'Atbash (Polish)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.atbashWithAlphabet(input, POLISH_ALPHABET) },
  { id: 'atbash_german', name: 'Atbash (German)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.atbashWithAlphabet(input, GERMAN_ALPHABET) },
  { id: 'atbash_turkish', name: 'Atbash (Turkish)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.atbashWithAlphabet(input, TURKISH_ALPHABET) },
  { id: 'atbash_cyrillic', name: 'Atbash (Cyrillic)', type: 'cipher', category: 'international', func: (input) => internationalCiphers.atbashWithAlphabet(input, CYRILLIC_ALPHABET) },
  
  { id: 'vigenere_polish_encode', name: 'Vigenère Encode (Polish)', type: 'cipher', category: 'international', func: (input, key) => internationalCiphers.vigenereWithAlphabet(input, key, true, POLISH_ALPHABET), params: ['key'] },
  { id: 'vigenere_polish_decode', name: 'Vigenère Decode (Polish)', type: 'cipher', category: 'international', func: (input, key) => internationalCiphers.vigenereWithAlphabet(input, key, false, POLISH_ALPHABET), params: ['key'] },
  { id: 'vigenere_german_encode', name: 'Vigenère Encode (German)', type: 'cipher', category: 'international', func: (input, key) => internationalCiphers.vigenereWithAlphabet(input, key, true, GERMAN_ALPHABET), params: ['key'] },
  { id: 'vigenere_german_decode', name: 'Vigenère Decode (German)', type: 'cipher', category: 'international', func: (input, key) => internationalCiphers.vigenereWithAlphabet(input, key, false, GERMAN_ALPHABET), params: ['key'] },
  { id: 'vigenere_turkish_encode', name: 'Vigenère Encode (Turkish)', type: 'cipher', category: 'international', func: (input, key) => internationalCiphers.vigenereWithAlphabet(input, key, true, TURKISH_ALPHABET), params: ['key'] },
  { id: 'vigenere_turkish_decode', name: 'Vigenère Decode (Turkish)', type: 'cipher', category: 'international', func: (input, key) => internationalCiphers.vigenereWithAlphabet(input, key, false, TURKISH_ALPHABET), params: ['key'] },
  
  { id: 'affine_polish_encode', name: 'Affine Encode (Polish)', type: 'cipher', category: 'international', func: (input, a = 5, b = 8) => internationalCiphers.affineWithAlphabet(input, parseInt(a), parseInt(b), true, POLISH_ALPHABET), params: ['a', 'b'] },
  { id: 'affine_polish_decode', name: 'Affine Decode (Polish)', type: 'cipher', category: 'international', func: (input, a = 5, b = 8) => internationalCiphers.affineWithAlphabet(input, parseInt(a), parseInt(b), false, POLISH_ALPHABET), params: ['a', 'b'] },
  
  // Hash functions
  { id: 'md5', name: 'MD5 Hash', type: 'hash', category: 'hash', func: hashes.hashMd5 },
  { id: 'md4', name: 'MD4 Hash', type: 'hash', category: 'hash', func: hashes.hashMd4 },
  { id: 'identify_hash', name: 'Identify Hash Type', type: 'analysis', category: 'hash', func: identifyHash },
  { id: 'sha1', name: 'SHA1 Hash', type: 'hash', category: 'hash', func: hashes.hashSha1 },
  { id: 'sha256', name: 'SHA256 Hash', type: 'hash', category: 'hash', func: hashes.hashSha256 },
  { id: 'sha384', name: 'SHA384 Hash', type: 'hash', category: 'hash', func: hashes.hashSha384 },
  { id: 'sha512', name: 'SHA512 Hash', type: 'hash', category: 'hash', func: hashes.hashSha512 },
  { id: 'lm', name: 'LM Hash', type: 'hash', category: 'hash', func: hashes.hashLm },
  { id: 'hmac_md5', name: 'HMAC-MD5', type: 'hash', category: 'hash', func: (input, key) => hashes.hmacMd5(key || '', input), params: ['key'] },
  { id: 'hmac_sha1', name: 'HMAC-SHA1', type: 'hash', category: 'hash', func: (input, key) => hashes.hmacSha1(key || '', input), params: ['key'] },
  { id: 'hmac_sha256', name: 'HMAC-SHA256', type: 'hash', category: 'hash', func: (input, key) => hashes.hmacSha256(key || '', input), params: ['key'] },
  { id: 'hmac_sha512', name: 'HMAC-SHA512', type: 'hash', category: 'hash', func: (input, key) => hashes.hmacSha512(key || '', input), params: ['key'] },
  { id: 'ntlm', name: 'NTLM Hash', type: 'hash', category: 'hash', func: hashes.hashNtlm },
  { id: 'ntlmv1', name: 'NetNTLMv1 Response', type: 'hash', category: 'hash', func: hashes.hashNtlmv1, params: ['username', 'domain', 'challenge'] },
  { id: 'ntlmv2', name: 'NetNTLMv2 Response', type: 'hash', category: 'hash', func: hashes.hashNtlmv2, params: ['username', 'domain', 'serverChallenge', 'clientChallenge'] },
  { id: 'mysql_old', name: 'MySQL OLD_PASSWORD', type: 'hash', category: 'hash', func: hashes.hashMysqlOld },
  { id: 'mysql', name: 'MySQL PASSWORD', type: 'hash', category: 'hash', func: hashes.hashMysql },

  // Additional hash digests (Whirlpool, Tiger)
  { id: 'whirlpool', name: 'Whirlpool', type: 'hash', category: 'hash', func: hashWhirlpool },
  { id: 'tiger', name: 'Tiger (192-bit)', type: 'hash', category: 'hash', func: hashTiger },
  { id: 'tiger2', name: 'Tiger2 (192-bit)', type: 'hash', category: 'hash', func: hashTiger2 },

  // HMAC completeness
  { id: 'hmac_sha224', name: 'HMAC-SHA224', type: 'hash', category: 'hash', func: (input, key) => macHmacSha224(input, key || ''), params: ['key'] },
  { id: 'hmac_sha384', name: 'HMAC-SHA384', type: 'hash', category: 'hash', func: (input, key) => macHmacSha384(input, key || ''), params: ['key'] },
  { id: 'hmac_sha3_256', name: 'HMAC-SHA3-256', type: 'hash', category: 'hash', func: (input, key) => macHmacSha3_256(input, key || ''), params: ['key'] },

  // Message Authentication Codes (MAC)
  { id: 'kmac128', name: 'KMAC128', type: 'hash', category: 'mac', func: macKmac128, params: ['macKey', 'customization', 'outputBits'] },
  { id: 'kmac256', name: 'KMAC256', type: 'hash', category: 'mac', func: macKmac256, params: ['macKey', 'customization', 'outputBits'] },
  { id: 'cshake128', name: 'cSHAKE128', type: 'hash', category: 'mac', func: macCshake128, params: ['customization', 'outputBits'] },
  { id: 'cshake256', name: 'cSHAKE256', type: 'hash', category: 'mac', func: macCshake256, params: ['customization', 'outputBits'] },
  { id: 'tuplehash128', name: 'TupleHash128', type: 'hash', category: 'mac', func: macTuplehash128, params: ['customization', 'outputBits'] },
  { id: 'tuplehash256', name: 'TupleHash256', type: 'hash', category: 'mac', func: macTuplehash256, params: ['customization', 'outputBits'] },
  { id: 'parallelhash128', name: 'ParallelHash128', type: 'hash', category: 'mac', func: macParallelhash128, params: ['blockSize', 'customization', 'outputBits'] },
  { id: 'parallelhash256', name: 'ParallelHash256', type: 'hash', category: 'mac', func: macParallelhash256, params: ['blockSize', 'customization', 'outputBits'] },
  { id: 'poly1305', name: 'Poly1305 (one-time MAC)', type: 'hash', category: 'mac', func: macPoly1305, params: ['polyKey'] },
  { id: 'aes_cmac', name: 'AES-CMAC', type: 'hash', category: 'mac', func: macAesCmac, params: ['macKey'] },
  { id: 'gmac', name: 'GMAC (AES)', type: 'hash', category: 'mac', func: macGmac, params: ['macKey', 'macIv'] },
  { id: 'siphash', name: 'SipHash-2-4', type: 'hash', category: 'mac', func: macSiphash24, params: ['macKey'] },

  // Advanced URL encoding
  { id: 'double_url_encode', name: 'Double URL Encode', type: 'encode', category: 'url', func: encoders.url.doubleUrlencode },
  { id: 'triple_url_encode', name: 'Triple URL Encode', type: 'encode', category: 'url', func: encoders.url.tripleUrlencode },
  { id: 'url_encode_all', name: 'URL Encode All Characters', type: 'encode', category: 'url', func: encoders.url.urlencodeAllChars },
  { id: 'url_encode_letters', name: 'URL Encode Alphanumeric Only', type: 'encode', category: 'url', func: encoders.url.urlencodeLettersOnly, params: ['includeDigits'] },
  { id: 'url_encode_path_safe', name: 'URL Encode (Preserve Path)', type: 'encode', category: 'url', func: encoders.url.urlencodePathSafe },
  
  // Unicode encoders

  { id: 'math_unicode_encode', name: 'Math Unicode Encode', type: 'encode', category: 'unicode', func: mathUnicodeLettersEncode },
  { id: 'math_unicode_chr_encode', name: 'Math Unicode Chr Encode', type: 'encode', category: 'unicode', func: mathUnicodeChrEncode },

  { id: 'math_unicode_chr_decode', name: 'Math Unicode Chr Decode', type: 'decode', category: 'unicode', func: decodeMathUnicodeChr },
  { id: 'math_unicode_letters_decode', name: 'Math Unicode Letters Decode', type: 'decode', category: 'unicode', func: decodeMathUnicodeLetters },

  { id: 'unicode_escape', name: 'Unicode Escape', type: 'encode', category: 'unicode', func: encoders.unicode.unicodeEscape },
  { id: 'unicode_mixed', name: 'Unicode Mixed Escape', type: 'encode', category: 'unicode', func: encoders.unicode.unicodeEscapeMixed },
  { id: 'unicode_overlong', name: 'Unicode Overlong UTF-8', type: 'encode', category: 'unicode', func: encoders.unicode.unicodeOverlongUtf8 },
  { id: 'zalgo', name: 'Zalgo Text', type: 'encode', category: 'unicode', func: encoders.unicode.unicodeZalgoEncode, params: ['intensity', 'upwards', 'downwards', 'middle'] },
  { id: 'homograph', name: 'Unicode Homograph', type: 'encode', category: 'unicode', func: encoders.unicode.unicodeHomographEncode },

  // UTF encode/decode
  { id: 'utf8_encode', name: 'UTF-8 Encode', type: 'encode', category: 'unicode', func: encoders.utf.encodeUtf8 },
  { id: 'utf8_decode', name: 'UTF-8 Decode', type: 'decode', category: 'unicode', func: decoders.utf.decodeUtf8 },
  { id: 'utf16_encode', name: 'UTF-16 LE Encode', type: 'encode', category: 'unicode', func: encoders.utf.encodeUtf16 },
  { id: 'utf16_decode', name: 'UTF-16 LE Decode', type: 'decode', category: 'unicode', func: decoders.utf.decodeUtf16 },
  { id: 'utf16be_encode', name: 'UTF-16 BE Encode', type: 'encode', category: 'unicode', func: encoders.utf.encodeUtf16Be },
  { id: 'utf16be_decode', name: 'UTF-16 BE Decode', type: 'decode', category: 'unicode', func: decoders.utf.decodeUtf16Be },
  { id: 'utf32_encode', name: 'UTF-32 LE Encode', type: 'encode', category: 'unicode', func: encoders.utf.encodeUtf32 },
  { id: 'utf32_decode', name: 'UTF-32 LE Decode', type: 'decode', category: 'unicode', func: decoders.utf.decodeUtf32 },
  { id: 'utf32be_encode', name: 'UTF-32 BE Encode', type: 'encode', category: 'unicode', func: encoders.utf.encodeUtf32Be },
  { id: 'utf32be_decode', name: 'UTF-32 BE Decode', type: 'decode', category: 'unicode', func: decoders.utf.decodeUtf32Be },

  // Case decode
  { id: 'case_variations_decode', name: 'Case Variations Decode', type: 'decode', category: 'advanced', func: decoders.advanced.decodeCaseVariations },

  // HTML encoders
  { id: 'html_named', name: 'HTML Named Entities', type: 'encode', category: 'html', func: encoders.html.htmlNamedEntities },
  { id: 'html_hex', name: 'HTML Hex Entities', type: 'encode', category: 'html', func: encoders.html.htmlHexEntities },
  { id: 'html_decimal', name: 'HTML Decimal Entities', type: 'encode', category: 'html', func: encoders.html.htmlDecimalEntities },
  { id: 'html_hex_zeros', name: 'HTML Hex (Leading Zeros)', type: 'encode', category: 'html', func: encoders.html.htmlHexEntitiesLeadingZeros },
  
  // JavaScript context
  { id: 'js_fromcharcode', name: 'JS String.fromCharCode', type: 'encode', category: 'javascript', func: encoders.javascript.jsStringFromcharcodeSplit },
  { id: 'js_eval_fromcharcode', name: 'JS eval(String.fromCharCode)', type: 'encode', category: 'javascript', func: encoders.javascript.jsEvalFromcharcode },
  { id: 'js_unicode', name: 'JS Unicode Escape', type: 'encode', category: 'javascript', func: encoders.javascript.jsUnicodeEscape },
  { id: 'js_hex', name: 'JS Hex Escape', type: 'encode', category: 'javascript', func: encoders.javascript.jsHexEscape },
  
  // SQL context
  { id: 'sql_char_hex', name: 'SQL CHAR/Hex Mixed', type: 'encode', category: 'sql', func: encoders.sql.sqlCharHexMixed },
  { id: 'sql_unhex', name: 'SQL UNHEX', type: 'encode', category: 'sql', func: encoders.sql.sqlUnhexEncode },
  { id: 'sql_hex_literal', name: 'SQL Hex Literal', type: 'encode', category: 'sql', func: encoders.sql.sqlHexLiteral },
  
  // PHP context
  { id: 'php_chr_hex', name: 'PHP chr()/hex Mixed', type: 'encode', category: 'php', func: encoders.php.phpChrHexMixed },
  { id: 'php_pack', name: 'PHP pack()', type: 'encode', category: 'php', func: encoders.php.phpPackEncode },
  
  // PowerShell context
  { id: 'ps_char_array', name: 'PowerShell Char Array', type: 'encode', category: 'powershell', func: encoders.powershell.powershellCharArray },
  { id: 'ps_format', name: 'PowerShell Format Operator', type: 'encode', category: 'powershell', func: encoders.powershell.powershellFormatOperator },
  { id: 'powershell_encodedcommand_encode', name: 'PowerShell EncodedCommand Encode', type: 'encode', category: 'powershell', func: encodePowershellEncodedCommand, params: ['pwshPrefix'] },

  // Case manipulation
  { id: 'mixed_case', name: 'Mixed Case', type: 'case', category: 'case', func: encoders.case.mixedCase },
  { id: 'alternating_case', name: 'Alternating Case', type: 'case', category: 'case', func: encoders.case.caseAlternatingEncode },
  { id: 'random_case', name: 'Random Case', type: 'case', category: 'case', func: encoders.case.caseRandomEncode },
  
  // Advanced techniques
  { id: 'invisible_unicode', name: 'Invisible Unicode', type: 'encode', category: 'advanced', func: encoders.advanced.invisibleUnicodeEncode },
  { id: 'format_string', name: 'Format String', type: 'encode', category: 'advanced', func: encoders.advanced.formatStringEncode },
  { id: 'printf_format', name: 'Printf Format', type: 'encode', category: 'advanced', func: encoders.advanced.printfFormatEncode },
  { id: 'null_terminate', name: 'Null Byte Terminate', type: 'encode', category: 'advanced', func: encoders.advanced.nullByteTerminate },
  { id: 'null_prefix', name: 'Null Byte Prefix', type: 'encode', category: 'advanced', func: encoders.advanced.nullBytePrefix },
  { id: 'null_scatter', name: 'Null Byte Scatter', type: 'encode', category: 'advanced', func: encoders.advanced.nullByteScatter },
  { id: 'path_traversal', name: 'Path Traversal Encode', type: 'encode', category: 'advanced', func: encoders.advanced.pathTraversalEncode },
  { id: 'crlf_injection', name: 'CRLF Injection', type: 'encode', category: 'advanced', func: encoders.advanced.crlfInjectionEncode },
  { id: 'punycode_encode', name: 'Punycode (IDN) Encode', type: 'encode', category: 'advanced', func: punycodeEncode },
  { id: 'punycode_decode', name: 'Punycode (IDN) Decode', type: 'decode', category: 'advanced', func: punycodeDecode },

  // Bitwise operations
  { id: 'xor_bitwise', name: 'Bitwise XOR (two inputs, bytes out)', type: 'bitwise', category: 'bitwise', func: bitwise.bitwiseXOR, params: ['input2', 'format'] },
  { id: 'and_bitwise', name: 'Bitwise AND (two inputs, bytes out)', type: 'bitwise', category: 'bitwise', func: bitwise.bitwiseAND, params: ['input2', 'format'] },
  { id: 'or_bitwise', name: 'Bitwise OR (two inputs, bytes out)', type: 'bitwise', category: 'bitwise', func: bitwise.bitwiseOR, params: ['input2', 'format'] },
  { id: 'not_bitwise', name: 'Bitwise NOT (bytes out)', type: 'bitwise', category: 'bitwise', func: bitwise.bitwiseNOT, params: ['format'] },
  { id: 'shift_left', name: 'Bit Shift Left', type: 'bitwise', category: 'bitwise', func: bitwise.bitShiftLeft, params: ['positions'] },
  { id: 'shift_right', name: 'Bit Shift Right', type: 'bitwise', category: 'bitwise', func: bitwise.bitShiftRight, params: ['positions'] },
  { id: 'rotate_left', name: 'Bit Rotate Left', type: 'bitwise', category: 'bitwise', func: bitwise.rotateLeft, params: ['positions'] },
  { id: 'rotate_right', name: 'Bit Rotate Right', type: 'bitwise', category: 'bitwise', func: bitwise.rotateRight, params: ['positions'] },
  
  // Compression operations
  { id: 'gzip_compress', name: 'Gzip Compress', type: 'compression', category: 'compression', func: compression.gzipCompress },
  { id: 'gzip_decompress', name: 'Gzip Decompress', type: 'compression', category: 'compression', func: compression.gzipDecompress, params: ['compressMaxOutputMB'] },
  { id: 'deflate_compress', name: 'Deflate Compress', type: 'compression', category: 'compression', func: compression.deflateCompress },
  { id: 'deflate_decompress', name: 'Deflate Decompress', type: 'compression', category: 'compression', func: compression.deflateDecompress, params: ['compressMaxOutputMB'] },
  { id: 'lzstring_compress', name: 'LZ-String Compress', type: 'compression', category: 'compression', func: compression.lzStringCompress },
  { id: 'lzstring_decompress', name: 'LZ-String Decompress', type: 'compression', category: 'compression', func: compression.lzStringDecompress },
  { id: 'rle_compress', name: 'RLE Compress', type: 'compression', category: 'compression', func: compression.rleCompress },
  { id: 'rle_decompress', name: 'RLE Decompress', type: 'compression', category: 'compression', func: compression.rleDecompress },
  { id: 'zstd_compress', name: 'Zstandard Compress', type: 'compression', category: 'compression', func: async (input) => {
    const r = await compressZstd(input);
    return Array.from(r).map(b => b.toString(16).padStart(2, '0')).join('');
  } },
  { id: 'zstd_decompress', name: 'Zstandard Decompress', type: 'compression', category: 'compression', params: ['compressMaxOutputMB'], func: async (input) => {
    const bytes = new Uint8Array((String(input).match(/[0-9a-fA-F]{2}/g) || []).map(b => parseInt(b, 16)));
    if (bytes.length === 0) return '';
    const r = await decompressZstd(bytes);
    return new TextDecoder().decode(r);
  } },

  // ===== Archive / container formats (ZIP, TAR, GZIP) =====
  { id: 'zip_create', name: 'ZIP Create (single file)', type: 'compression', category: 'archive', func: zipCreate, params: ['zipFilename', 'archiveFormat'] },
  { id: 'unzip_list', name: 'ZIP List Entries', type: 'compression', category: 'archive', func: unzipList },
  { id: 'unzip_extract', name: 'ZIP Extract Entry', type: 'compression', category: 'archive', func: unzipExtract, params: ['zipEntryName', 'archiveExtractAs', 'compressMaxOutputMB'] },
  { id: 'tar_create', name: 'TAR Create (single file)', type: 'compression', category: 'archive', func: tarCreate, params: ['tarFilename', 'archiveFormat'] },
  { id: 'tar_list', name: 'TAR List Entries', type: 'compression', category: 'archive', func: tarList },
  { id: 'tar_extract', name: 'TAR Extract Entry', type: 'compression', category: 'archive', func: tarExtract, params: ['tarEntryName', 'archiveExtractAs'] },
  { id: 'gzip_info', name: 'Gzip Member Info', type: 'compression', category: 'archive', func: gzipInfo },

  // ===== PGP / OpenPGP (RFC 4880 / 9580) =====
  { id: 'pgp_generate_keypair', name: 'PGP Generate Keypair', type: 'crypto', category: 'pgp', func: pgpGenerateKeypair, params: ['pgpName', 'pgpEmail', 'pgpPassphrase', 'pgpKeyType', 'pgpCurve', 'pgpRsaBits'] },
  { id: 'pgp_encrypt', name: 'PGP Encrypt', type: 'crypto', category: 'pgp', func: pgpEncrypt, params: ['pgpRecipientKey'] },
  { id: 'pgp_decrypt', name: 'PGP Decrypt', type: 'crypto', category: 'pgp', func: pgpDecrypt, params: ['pgpPrivateKey', 'pgpPassphrase', 'pgpVerifyKey', 'pgpSigStatus'] },
  { id: 'pgp_sign', name: 'PGP Sign', type: 'crypto', category: 'pgp', func: pgpSign, params: ['pgpPrivateKey', 'pgpPassphrase', 'pgpSignMode'] },
  { id: 'pgp_verify', name: 'PGP Verify', type: 'crypto', category: 'pgp', func: pgpVerify, params: ['pgpPublicKey', 'pgpDetachedSig'] },
  { id: 'pgp_parse_key', name: 'PGP Key / Packet Parser', type: 'crypto', category: 'pgp', func: pgpParseKey },

  // Data format operations
  { id: 'csv_to_json', name: 'CSV to JSON', type: 'dataformat', category: 'dataformat', func: dataformat.csvToJson },
  { id: 'json_validate', name: 'Validate JSON', type: 'dataformat', category: 'dataformat', func: dataformat.jsonValidate },
  { id: 'json_minify', name: 'Minify JSON', type: 'dataformat', category: 'dataformat', func: dataformat.jsonMinify },
  { id: 'json_beautify', name: 'Beautify JSON', type: 'dataformat', category: 'dataformat', func: dataformat.jsonBeautify },
  { id: 'json_to_xml', name: 'JSON to XML', type: 'dataformat', category: 'dataformat', func: dataformat.jsonToXml },
  { id: 'json_to_csv', name: 'JSON to CSV', type: 'dataformat', category: 'dataformat', func: dataformat.jsonToCsv },
  { id: 'xml_beautify', name: 'Beautify XML', type: 'dataformat', category: 'dataformat', func: dataformat.xmlBeautify },
  { id: 'xml_minify', name: 'Minify XML', type: 'dataformat', category: 'dataformat', func: dataformat.xmlMinify },
  { id: 'xml_to_json', name: 'XML to JSON', type: 'dataformat', category: 'dataformat', func: dataformat.xmlToJson },
  { id: 'yaml_to_json', name: 'YAML to JSON', type: 'dataformat', category: 'dataformat', func: dataformat.yamlToJson },
  { id: 'js_minify', name: 'Minify JavaScript', type: 'dataformat', category: 'dataformat', func: jsMinify },
  { id: 'js_beautify', name: 'Beautify JavaScript', type: 'dataformat', category: 'dataformat', func: jsBeautify, params: ['indentSize'] },
  
  // Extraction operations
  { id: 'extract_urls', name: 'Extract URLs', type: 'extraction', category: 'extraction', func: extraction.extractURLs },
  { id: 'extract_emails', name: 'Extract Email Addresses', type: 'extraction', category: 'extraction', func: extraction.extractEmails },
  { id: 'extract_ips', name: 'Extract IP Addresses', type: 'extraction', category: 'extraction', func: extraction.extractIPs },
  { id: 'extract_hashes', name: 'Extract Hash Values', type: 'extraction', category: 'extraction', func: extraction.extractHashes },
  { id: 'extract_domains', name: 'Extract Domains', type: 'extraction', category: 'extraction', func: extraction.extractDomains },
  { id: 'extract_phones', name: 'Extract Phone Numbers', type: 'extraction', category: 'extraction', func: extraction.extractPhoneNumbers },
  { id: 'extract_macs', name: 'Extract MAC Addresses', type: 'extraction', category: 'extraction', func: extraction.extractMACAddresses },
  { id: 'extract_uuids', name: 'Extract UUIDs', type: 'extraction', category: 'extraction', func: extraction.extractUUIDs },
  { id: 'extract_base64', name: 'Extract Base64', type: 'extraction', category: 'extraction', func: extraction.extractBase64 },
  
  // Cryptographic Operations - Unified with full parameter support
  
  // Key Generation
  { id: 'rsa_generate', name: 'Generate RSA Key Pair', type: 'crypto', category: 'crypto', func: async (_input, keySize) => {
    // Returns the key-pair object (publicKeyPem / privateKeyPem / ...) with a text form,
    // so the output box and the next recipe step see readable PEM instead of [object Object].
    // The text form (both PEM blocks) is accepted as-is by every RSA key parameter:
    // each operation picks the half it needs.
    let bits = parseInt(keySize, 10);
    if (!Number.isFinite(bits) || bits < 1024 || bits > 16384) bits = 2048;
    const kp = await crypto.rsa.generateKeyPair(bits);
    try {
      const k = await loadRsaKey(kp.privateKeyPem, { need: 'private' });
      kp.publicKeyPemPkcs1 = rsaToPem({ ...k, isPrivate: false }, 'pkcs1');
      kp.privateKeyPemPkcs1 = rsaToPem(k, 'pkcs1');
      kp.fingerprintSha256 = fingerprint(k);
    } catch { /* keep the SPKI / PKCS#8 forms */ }
    Object.defineProperty(kp, 'toString', {
      enumerable: false,
      value() { return `Algorithm: RSA-${bits}\n\nPublicKey:\n${this.publicKeyPem}\n\nPrivateKey:\n${this.privateKeyPem}`; }
    });
    return kp;
  }, params: ['keySize'] },
  { id: 'aes_generate', name: 'Generate AES Key', type: 'crypto', category: 'crypto', func: (_input, keySize) => generateAesKey(parseInt(keySize) || 256), params: ['keySize'] },
  { id: 'aes_key_from_password', name: 'Generate AES Key from Password', type: 'crypto', category: 'crypto', func: (input, password, keySize, method, salt, iterations, outputFormat) =>
    generateAesKeyFromPassword(password || input, { keySize: parseInt(keySize) || 256, method, salt, iterations: minIntOrD(iterations, 100000, 'Iterations'), outputFormat }),
    params: ['password', 'keySize', 'method', 'salt', 'iterations', 'outputFormat'] },
  
  // AES Operations - Unified
  { id: 'aes_encrypt', name: 'AES Encrypt', type: 'crypto', category: 'crypto', func: (input, key, iv, mode = 'GCM', keyFormat, keyDerivation, salt, iterations, associatedData, outputFormat, ivFormat, saltFormat, aadFormat) => 
    aesTransform(input, { key, iv, mode, keyFormat, keyDerivation, salt, iterations, associatedData, outputFormat, ivFormat, saltFormat, aadFormat, operation: 'encrypt' }), 
    params: ['key', 'iv', 'mode', 'keyFormat', 'keyDerivation', 'salt', 'iterations', 'associatedData', 'outputFormat', 'ivFormat', 'saltFormat', 'aadFormat'] },
  { id: 'aes_decrypt', name: 'AES Decrypt', type: 'crypto', category: 'crypto', func: (input, key, iv, mode = 'GCM', keyFormat, keyDerivation, salt, iterations, associatedData, outputFormat, ivFormat, saltFormat, aadFormat, plainFormat) => 
    aesTransform(input, { key, iv, mode, keyFormat, keyDerivation, salt, iterations, associatedData, outputFormat, ivFormat, saltFormat, aadFormat, plainFormat, operation: 'decrypt' }), 
    params: ['key', 'iv', 'mode', 'keyFormat', 'keyDerivation', 'salt', 'iterations', 'associatedData', 'outputFormat', 'ivFormat', 'saltFormat', 'aadFormat', 'plainFormat'] },
  
  // RSA Operations - Unified
  // RSA Encrypt / Decrypt = RSA-OAEP (SHA-256 by default). Old recipes used
  // { key, keyFormat, outputFormat }: legacyParams maps them onto the new names.
  { id: 'rsa_encrypt', name: 'RSA Encrypt', type: 'crypto', category: 'crypto', func: rsa_oaep_encrypt,
    params: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaMsgFormat', 'rsaOutFormat'],
    keyUse: { rsaKey: 'public' }, legacyParams: { key: 'rsaKey', outputFormat: 'rsaOutFormat' } },
  { id: 'rsa_decrypt', name: 'RSA Decrypt', type: 'crypto', category: 'crypto', func: rsa_oaep_decrypt,
    params: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaInFormat', 'rsaPlainFormat', 'keyPassphrase', 'oaepFallback'],
    keyUse: { rsaKey: 'private' }, legacyParams: { key: 'rsaKey' } },
  
  // Other existing operations
  { id: 'envelope_encrypt', name: 'Envelope Encrypt', type: 'crypto', category: 'crypto', func: withRsaPem(crypto.envelope.encryptShort, 'public'), params: ['publicKey'], keyUse: { publicKey: 'public' } },
  { id: 'envelope_decrypt', name: 'Envelope Decrypt', type: 'crypto', category: 'crypto', func: withRsaPem(crypto.envelope.decrypt, 'private'), params: ['privateKey'], keyUse: { privateKey: 'private' } },
  { id: 'password_encrypt', name: 'Password Encrypt (AES-GCM)', type: 'crypto', category: 'crypto', func: crypto.password.encryptString, params: ['password'] },
  { id: 'password_decrypt', name: 'Password Decrypt (AES-GCM)', type: 'crypto', category: 'crypto', func: crypto.password.decryptString, params: ['password'] },
  { id: 'compress_encrypt', name: 'Compress + Encrypt', type: 'crypto', category: 'crypto', func: crypto.compression.compressEncryptString, params: ['password'] },
  { id: 'decrypt_decompress', name: 'Decrypt + Decompress', type: 'crypto', category: 'crypto', func: crypto.compression.decryptDecompressString, params: ['password'] },
  { id: 'sign_message', name: 'Digital Sign', type: 'crypto', category: 'crypto', func: withRsaPem(crypto.signature.sign, 'private'), params: ['privateKey'], keyUse: { privateKey: 'private' } },
  { id: 'verify_signature', name: 'Verify Signature', type: 'crypto', category: 'crypto', func: verifySignatureGeneric, params: ['signature', 'publicKey', 'sigScheme', 'sigHash', 'verifySaltLength', 'verifyMsgFormat'], keyUse: { publicKey: 'public' } },
  
  // Advanced Crypto Operations - Unified
  { id: 'rc4_encrypt', name: 'RC4 Encrypt', type: 'crypto', category: 'crypto_advanced', func: (input, key, keyFormat, outputFormat) => 
    rc4Transform(input, { key, keyFormat, outputFormat, operation: 'encrypt' }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'rc4_decrypt', name: 'RC4 Decrypt', type: 'crypto', category: 'crypto_advanced', func: (input, key, keyFormat, outputFormat) => 
    rc4Transform(input, { key, keyFormat, outputFormat, operation: 'decrypt' }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'blowfish_encrypt', name: 'Blowfish Encrypt', type: 'crypto', category: 'crypto_advanced', func: (input, key, keyFormat, outputFormat) => 
    blowfishTransform(input, { key, keyFormat, outputFormat, operation: 'encrypt' }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'blowfish_decrypt', name: 'Blowfish Decrypt', type: 'crypto', category: 'crypto_advanced', func: (input, key, keyFormat, outputFormat) => 
    blowfishTransform(input, { key, keyFormat, outputFormat, operation: 'decrypt' }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'bcrypt_hash', name: 'bcrypt Hash', type: 'hash', category: 'crypto_advanced', func: hashes.bcryptHash, params: ['salt', 'rounds'] },
  { id: 'scrypt_hash', name: 'scrypt Hash', type: 'hash', category: 'crypto_advanced', func: hashes.scryptHash, params: ['salt', 'N', 'r', 'p'] },
  { id: 'argon2_hash', name: 'Argon2 Hash', type: 'hash', category: 'crypto_advanced', func: hashes.argon2Hash, params: ['salt', 'iterations', 'memory', 'parallelism'] },
  { id: 'django_pbkdf2_sha256', name: 'Django PBKDF2-SHA256', type: 'hash', category: 'crypto_advanced', func: (input, salt, iterations) => djangoPbkdf2Sha256(input, salt, iterations), params: ['salt', 'iterations'] },
  { id: 'phpass_hash', name: 'phpass / WordPress Hash', type: 'hash', category: 'crypto_advanced', func: (input, salt, iterationCountLog2) => phpassHash(input, salt, iterationCountLog2), params: ['salt', 'iterationCountLog2'] },
  { id: 'phpass_verify', name: 'phpass / WordPress Verify', type: 'hash', category: 'crypto_advanced', func: (input, hash) => (phpassVerify(input, hash) ? 'Password matches' : 'Password does not match'), params: ['hash'] },
  { id: 'php_bcrypt_hash', name: 'PHP password_hash (bcrypt $2y$)', type: 'hash', category: 'crypto_advanced', func: (input, rounds) => phpBcrypt(input, rounds), params: ['rounds'] },
  { id: 'kerberos_encrypt', name: 'Kerberos Encrypt', type: 'crypto', category: 'crypto_advanced', func: ciphers.kerberosEncrypt, params: ['key', 'keyType'] },
  { id: 'kerberos_decrypt', name: 'Kerberos Decrypt', type: 'crypto', category: 'crypto_advanced', func: ciphers.kerberosDecrypt, params: ['key', 'keyType'] },

  // Post-Quantum Cryptography (FIPS 203/204/205 + Falcon) via @noble/post-quantum
  { id: 'mlkem_keygen', name: 'ML-KEM Keygen (Kyber)', type: 'crypto', category: 'postquantum', func: mlkem_keygen, params: ['mlkemLevel'] },
  { id: 'mlkem_encapsulate', name: 'ML-KEM Encapsulate', type: 'crypto', category: 'postquantum', func: mlkem_encapsulate, params: ['mlkemLevel'] },
  { id: 'mlkem_decapsulate', name: 'ML-KEM Decapsulate', type: 'crypto', category: 'postquantum', func: mlkem_decapsulate, params: ['pqSecretKey', 'mlkemLevel'] },
  { id: 'mldsa_keygen', name: 'ML-DSA Keygen (Dilithium)', type: 'crypto', category: 'postquantum', func: mldsa_keygen, params: ['mldsaLevel'] },
  { id: 'mldsa_sign', name: 'ML-DSA Sign', type: 'crypto', category: 'postquantum', func: mldsa_sign, params: ['pqSecretKey', 'mldsaLevel'] },
  { id: 'mldsa_verify', name: 'ML-DSA Verify', type: 'crypto', category: 'postquantum', func: mldsa_verify, params: ['pqSignature', 'pqPublicKey', 'mldsaLevel'] },
  { id: 'slhdsa_keygen', name: 'SLH-DSA Keygen (SPHINCS+)', type: 'crypto', category: 'postquantum', func: slhdsa_keygen, params: ['slhVariant'] },
  { id: 'slhdsa_sign', name: 'SLH-DSA Sign', type: 'crypto', category: 'postquantum', func: slhdsa_sign, params: ['pqSecretKey', 'slhVariant'] },
  { id: 'slhdsa_verify', name: 'SLH-DSA Verify', type: 'crypto', category: 'postquantum', func: slhdsa_verify, params: ['pqSignature', 'pqPublicKey', 'slhVariant'] },
  { id: 'falcon_keygen', name: 'Falcon Keygen', type: 'crypto', category: 'postquantum', func: falcon_keygen, params: ['falconVariant'] },
  { id: 'falcon_sign', name: 'Falcon Sign', type: 'crypto', category: 'postquantum', func: falcon_sign, params: ['pqSecretKey', 'falconVariant'] },
  { id: 'falcon_verify', name: 'Falcon Verify', type: 'crypto', category: 'postquantum', func: falcon_verify, params: ['pqSignature', 'pqPublicKey', 'falconVariant'] },

  // Post-quantum / traditional HYBRID key exchange (RFC 10024) + CNSA 2.0 + PQC format decode (pq_hybrid)
  { id: 'hybrid_kem_keygen', name: 'Hybrid KEM Keygen (RFC 10024)', type: 'crypto', category: 'pq_hybrid', func: hybrid_kem_keygen, params: ['hybridSuite'] },
  { id: 'hybrid_kem_encapsulate', name: 'Hybrid KEM Encapsulate', type: 'crypto', category: 'pq_hybrid', func: hybrid_kem_encapsulate, params: ['hybridSuite'] },
  { id: 'hybrid_kem_decapsulate', name: 'Hybrid KEM Decapsulate', type: 'crypto', category: 'pq_hybrid', func: hybrid_kem_decapsulate, params: ['pqSecretKey', 'hybridSuite'] },
  { id: 'tls_group_parse', name: 'TLS supported_groups / key_share parser', type: 'crypto', category: 'pq_hybrid', func: tls_group_parse, params: [] },
  { id: 'cnsa_check', name: 'CNSA 2.0 Compliance Checker', type: 'crypto', category: 'pq_hybrid', func: cnsa_check, params: [] },

  // Modern elliptic-curve signatures + key agreement + classic DH (ecc_modern)
  { id: 'ed25519_keygen', name: 'Ed25519 Keygen', type: 'crypto', category: 'ecc_modern', func: ed25519_keygen, params: [] },
  { id: 'ed25519_sign', name: 'Ed25519 Sign', type: 'crypto', category: 'ecc_modern', func: ed25519_sign, params: ['ed25519PrivateKey'] },
  { id: 'ed25519_verify', name: 'Ed25519 Verify', type: 'crypto', category: 'ecc_modern', func: ed25519_verify, params: ['ecSignature', 'ed25519PublicKey'] },
  { id: 'ed448_keygen', name: 'Ed448 Keygen', type: 'crypto', category: 'ecc_modern', func: ed448_keygen, params: [] },
  { id: 'ed448_sign', name: 'Ed448 Sign', type: 'crypto', category: 'ecc_modern', func: ed448_sign, params: ['ed25519PrivateKey'] },
  { id: 'ed448_verify', name: 'Ed448 Verify', type: 'crypto', category: 'ecc_modern', func: ed448_verify, params: ['ecSignature', 'ed25519PublicKey'] },
  { id: 'x25519_keygen', name: 'X25519 Keygen', type: 'crypto', category: 'ecc_modern', func: x25519_keygen, params: [] },
  { id: 'x25519_derive', name: 'X25519 Derive Shared Secret', type: 'crypto', category: 'ecc_modern', func: x25519_derive, params: ['peerPublicKey'] },
  { id: 'x448_keygen', name: 'X448 Keygen', type: 'crypto', category: 'ecc_modern', func: x448_keygen, params: [] },
  { id: 'x448_derive', name: 'X448 Derive Shared Secret', type: 'crypto', category: 'ecc_modern', func: x448_derive, params: ['peerPublicKey'] },
  { id: 'dh_generate', name: 'Diffie-Hellman Generate (MODP)', type: 'crypto', category: 'ecc_modern', func: dh_generate, params: ['dhGroup'] },
  { id: 'dh_derive', name: 'Diffie-Hellman Derive Shared Secret', type: 'crypto', category: 'ecc_modern', func: dh_derive, params: ['peerPublicKey', 'dhP', 'dhG'] },

  // Signature + RSA scheme variants (signatures)
  { id: 'rsa_pss_sign', name: 'RSA-PSS Sign', type: 'crypto', category: 'signatures', func: rsa_pss_sign, params: ['rsaKey', 'sigHash', 'saltLength', 'rsaMsgFormat', 'rsaOutFormat', 'keyPassphrase'], keyUse: { rsaKey: 'private' } },
  { id: 'rsa_pss_verify', name: 'RSA-PSS Verify', type: 'crypto', category: 'signatures', func: rsa_pss_verify, params: ['rsaSignature', 'rsaKey', 'sigHash', 'saltLength', 'rsaMsgFormat', 'rsaInFormat'], keyUse: { rsaKey: 'public' } },
  { id: 'rsa_oaep_encrypt', name: 'RSA-OAEP Encrypt', type: 'crypto', category: 'signatures', func: rsa_oaep_encrypt, params: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaMsgFormat', 'rsaOutFormat'], keyUse: { rsaKey: 'public' } },
  { id: 'rsa_oaep_decrypt', name: 'RSA-OAEP Decrypt', type: 'crypto', category: 'signatures', func: rsa_oaep_decrypt, params: ['rsaKey', 'sigHash', 'oaepLabel', 'rsaInFormat', 'rsaPlainFormat', 'keyPassphrase', 'oaepFallback'], keyUse: { rsaKey: 'private' } },
  { id: 'rsa_pkcs1v15_sign', name: 'RSA PKCS#1 v1.5 Sign', type: 'crypto', category: 'signatures', func: rsa_pkcs1v15_sign, params: ['rsaKey', 'sigHash', 'rsaMsgFormat', 'rsaOutFormat', 'keyPassphrase'], keyUse: { rsaKey: 'private' } },
  { id: 'rsa_pkcs1v15_verify', name: 'RSA PKCS#1 v1.5 Verify', type: 'crypto', category: 'signatures', func: rsa_pkcs1v15_verify, params: ['rsaSignature', 'rsaKey', 'sigHash', 'rsaMsgFormat', 'rsaInFormat'], keyUse: { rsaKey: 'public' } },
  { id: 'rsa_pkcs1v15_encrypt', name: 'RSA PKCS#1 v1.5 Encrypt', type: 'crypto', category: 'signatures', func: rsa_pkcs1v15_encrypt, params: ['rsaKey', 'rsaMsgFormat', 'rsaOutFormat'], keyUse: { rsaKey: 'public' } },
  { id: 'rsa_pkcs1v15_decrypt', name: 'RSA PKCS#1 v1.5 Decrypt', type: 'crypto', category: 'signatures', func: rsa_pkcs1v15_decrypt, params: ['rsaKey', 'rsaInFormat', 'rsaPlainFormat', 'keyPassphrase'], keyUse: { rsaKey: 'private' } },
  { id: 'ed25519ph_sign', name: 'Ed25519ph Sign (prehash)', type: 'crypto', category: 'signatures', func: ed25519ph_sign, params: ['edPrivateKey'] },
  { id: 'ed25519ph_verify', name: 'Ed25519ph Verify (prehash)', type: 'crypto', category: 'signatures', func: ed25519ph_verify, params: ['edSignature', 'edPublicKey'] },
  { id: 'ed25519ctx_sign', name: 'Ed25519ctx Sign (context)', type: 'crypto', category: 'signatures', func: ed25519ctx_sign, params: ['edPrivateKey', 'edContext'] },
  { id: 'ed25519ctx_verify', name: 'Ed25519ctx Verify (context)', type: 'crypto', category: 'signatures', func: ed25519ctx_verify, params: ['edSignature', 'edPublicKey', 'edContext'] },
  { id: 'ed448ph_sign', name: 'Ed448ph Sign (prehash)', type: 'crypto', category: 'signatures', func: ed448ph_sign, params: ['edPrivateKey'] },
  { id: 'ed448ph_verify', name: 'Ed448ph Verify (prehash)', type: 'crypto', category: 'signatures', func: ed448ph_verify, params: ['edSignature', 'edPublicKey'] },
  { id: 'lms_verify', name: 'LMS/HSS Verify (RFC 8554)', type: 'crypto', category: 'signatures', func: lms_verify, params: ['hbsSignature', 'hbsPublicKey'] },

  // DES/TripleDES operations - Unified
  { id: 'des_encrypt', name: 'DES Encrypt', type: 'cipher', category: 'crypto_legacy', func: (input, key, keyFormat, outputFormat) => 
    desTransform(input, { key, keyFormat, outputFormat, mode: 'DES', operation: 'encrypt' }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'des_decrypt', name: 'DES Decrypt', type: 'cipher', category: 'crypto_legacy', func: (input, key, keyFormat, outputFormat) => 
    desTransform(input, { key, keyFormat, outputFormat, mode: 'DES', operation: 'decrypt' }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'tripledes_encrypt', name: '3DES Encrypt', type: 'cipher', category: 'crypto_legacy', func: (input, key, keyFormat, outputFormat) => 
    desTransform(input, { key, keyFormat, outputFormat, mode: '3DES', operation: 'encrypt' }), 
    params: ['key', 'keyFormat', 'outputFormat'] },
  { id: 'tripledes_decrypt', name: '3DES Decrypt', type: 'cipher', category: 'crypto_legacy', func: (input, key, keyFormat, outputFormat) =>
    desTransform(input, { key, keyFormat, outputFormat, mode: '3DES', operation: 'decrypt' }),
    params: ['key', 'keyFormat', 'outputFormat'] },

  // ===== MODERN BLOCK CIPHERS (non-AES) =====
  // Each primitive is KAT-verified against the designers'/NIST/RFC single-block test
  // vector (see tests/blockciphers.test.mjs). ECB + CBC modes, PKCS#7 padding.
  // Params: key, keyFormat (auto/text/hex/base64), iv (hex, CBC only), blockMode (ECB/CBC),
  // outputFormat (ciphertext encoding hex/base64 - also the input encoding on decrypt).
  { id: 'twofish_encrypt', name: 'Twofish Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('twofish', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'twofish_decrypt', name: 'Twofish Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('twofish', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'serpent_encrypt', name: 'Serpent Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('serpent', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'serpent_decrypt', name: 'Serpent Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('serpent', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'camellia_encrypt', name: 'Camellia Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('camellia', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'camellia_decrypt', name: 'Camellia Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('camellia', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'cast5_encrypt', name: 'CAST5 Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('cast5', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'cast5_decrypt', name: 'CAST5 Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('cast5', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'idea_encrypt', name: 'IDEA Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('idea', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'idea_decrypt', name: 'IDEA Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('idea', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'rc5_encrypt', name: 'RC5 Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('rc5', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'rc5_decrypt', name: 'RC5 Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('rc5', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'rc6_encrypt', name: 'RC6 Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('rc6', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'rc6_decrypt', name: 'RC6 Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('rc6', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'sm4_encrypt', name: 'SM4 Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('sm4', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'sm4_decrypt', name: 'SM4 Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('sm4', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'aria_encrypt', name: 'ARIA Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('aria', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'aria_decrypt', name: 'ARIA Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('aria', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'seed_encrypt', name: 'SEED Encrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherEncrypt('seed', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },
  { id: 'seed_decrypt', name: 'SEED Decrypt', type: 'crypto', category: 'block_cipher', func: (input, key, keyFormat, iv, blockMode, outputFormat) =>
    blockCipherDecrypt('seed', input, { key, keyFormat, iv, mode: blockMode, outputFormat }), params: ['key', 'keyFormat', 'iv', 'blockMode', 'outputFormat'] },

  // ===== CRYPTO PRIMITIVE CONSTRUCTION KIT (build your own cipher) =====
  // GF(2^8) field arithmetic + AES building blocks + generic composable primitives.
  // Every op takes a hex string and returns a hex string; second operands (key,
  // S-box, block, round key) are NAMED params so they wire as graph ports too.
  { id: 'gf_mul', name: 'GF(2^8) Multiply', type: 'crypto', category: 'primitives', func: gf_mul, params: ['operandB', 'polynomial'] },
  { id: 'gf_inverse', name: 'GF(2^8) Inverse', type: 'crypto', category: 'primitives', func: gf_inverse, params: ['polynomial'] },
  { id: 'gf_add', name: 'GF(2^8) Add (XOR)', type: 'crypto', category: 'primitives', func: gf_add, params: ['operandB'] },
  { id: 'gf_pow', name: 'GF(2^8) Power', type: 'crypto', category: 'primitives', func: gf_pow, params: ['gfExponent', 'polynomial'] },
  { id: 'aes_sbox', name: 'AES S-box (bytes)', type: 'crypto', category: 'primitives', func: aes_sbox, params: [] },
  { id: 'aes_inv_sbox', name: 'AES Inverse S-box (bytes)', type: 'crypto', category: 'primitives', func: aes_inv_sbox, params: [] },
  { id: 'aes_subbytes', name: 'AES SubBytes (state)', type: 'crypto', category: 'primitives', func: aes_subbytes, params: [] },
  { id: 'aes_inv_subbytes', name: 'AES Inv SubBytes (state)', type: 'crypto', category: 'primitives', func: aes_inv_subbytes, params: [] },
  { id: 'aes_shiftrows', name: 'AES ShiftRows', type: 'crypto', category: 'primitives', func: aes_shiftrows, params: [] },
  { id: 'aes_inv_shiftrows', name: 'AES Inv ShiftRows', type: 'crypto', category: 'primitives', func: aes_inv_shiftrows, params: [] },
  { id: 'aes_mixcolumns', name: 'AES MixColumns', type: 'crypto', category: 'primitives', func: aes_mixcolumns, params: [] },
  { id: 'aes_inv_mixcolumns', name: 'AES Inv MixColumns', type: 'crypto', category: 'primitives', func: aes_inv_mixcolumns, params: [] },
  { id: 'aes_addroundkey', name: 'AES AddRoundKey', type: 'crypto', category: 'primitives', func: aes_addroundkey, params: ['roundKey'] },
  { id: 'aes_key_expansion', name: 'AES Key Expansion', type: 'crypto', category: 'primitives', func: aes_key_expansion, params: [] },
  { id: 'aes_round_key', name: 'AES Extract Round Key', type: 'crypto', category: 'primitives', func: aes_round_key, params: ['roundIndex'] },
  { id: 'aes_block_encrypt_from_primitives', name: 'AES Block Encrypt (from primitives)', type: 'crypto', category: 'primitives', func: aes_block_encrypt_from_primitives, params: ['aesKey'] },
  { id: 'aes_block_decrypt_from_primitives', name: 'AES Block Decrypt (from primitives)', type: 'crypto', category: 'primitives', func: aes_block_decrypt_from_primitives, params: ['aesKey'] },
  { id: 'sub_bytes', name: 'SubBytes (custom S-box)', type: 'crypto', category: 'primitives', func: sub_bytes, params: ['sboxTable'] },
  { id: 'inv_sub_bytes', name: 'Inv SubBytes (custom S-box)', type: 'crypto', category: 'primitives', func: inv_sub_bytes, params: ['sboxTable'] },
  // Generic parametrized building blocks (SPN / Feistel / ARX / key schedule / stream)
  { id: 'sbox_generate', name: 'Generate S-box (poly + affine)', type: 'crypto', category: 'primitives', func: sbox_generate, params: ['polynomial', 'affineMatrix', 'affineConst'] },
  { id: 'shift_rows', name: 'Shift Rows (generic)', type: 'crypto', category: 'primitives', func: shift_rows, params: ['stateRows', 'stateCols', 'offsets', 'direction'] },
  { id: 'shift_rows_inverse', name: 'Shift Rows (inverse)', type: 'crypto', category: 'primitives', func: shift_rows_inverse, params: ['stateRows', 'stateCols', 'offsets', 'direction'] },
  { id: 'mix_columns', name: 'Mix Columns (generic)', type: 'crypto', category: 'primitives', func: mix_columns, params: ['matrix', 'polynomial', 'stateRows', 'stateCols'] },
  { id: 'mix_columns_inverse', name: 'Mix Columns (inverse)', type: 'crypto', category: 'primitives', func: mix_columns_inverse, params: ['matrix', 'polynomial', 'stateRows', 'stateCols'] },
  { id: 'linear_layer', name: 'Linear Layer (GF(2) bit-matrix)', type: 'crypto', category: 'primitives', func: linear_layer, params: ['bitMatrix'] },
  { id: 'linear_layer_inverse', name: 'Linear Layer (inverse)', type: 'crypto', category: 'primitives', func: linear_layer_inverse, params: ['bitMatrix'] },
  { id: 'swap_halves', name: 'Swap Halves (Feistel)', type: 'crypto', category: 'primitives', func: swap_halves, params: [] },
  { id: 'add_mod', name: 'Add Modulo 2^w (ARX)', type: 'crypto', category: 'primitives', func: add_mod, params: ['operandB', 'wordSize', 'endian'] },
  { id: 'sub_mod', name: 'Subtract Modulo 2^w (ARX)', type: 'crypto', category: 'primitives', func: sub_mod, params: ['operandB', 'wordSize', 'endian'] },
  { id: 'round_constant', name: 'Round Constant (Rcon)', type: 'crypto', category: 'primitives', func: round_constant, params: ['rconIndex', 'polynomial'] },
  { id: 'rotate_bytes_left', name: 'Rotate Bytes Left', type: 'crypto', category: 'primitives', func: rotate_bytes_left, params: ['rotateAmount'] },
  { id: 'rotate_bytes_right', name: 'Rotate Bytes Right', type: 'crypto', category: 'primitives', func: rotate_bytes_right, params: ['rotateAmount'] },
  { id: 'lfsr_step', name: 'LFSR Step (Fibonacci)', type: 'crypto', category: 'primitives', func: lfsr_step, params: ['lfsrTaps', 'lfsrWidth'] },
  { id: 'permute_bytes', name: 'Permute Bytes', type: 'crypto', category: 'primitives', func: permute_bytes, params: ['permTable'] },
  { id: 'permute_bytes_inverse', name: 'Permute Bytes (inverse)', type: 'crypto', category: 'primitives', func: permute_bytes_inverse, params: ['permTable'] },
  { id: 'permute_bits', name: 'Permute Bits', type: 'crypto', category: 'primitives', func: permute_bits, params: ['permTable'] },
  { id: 'permute_bits_inverse', name: 'Permute Bits (inverse)', type: 'crypto', category: 'primitives', func: permute_bits_inverse, params: ['permTable'] },
  { id: 'p_box', name: 'P-box (bit permutation)', type: 'crypto', category: 'primitives', func: p_box, params: ['permTable'] },
  { id: 'xor_blocks', name: 'XOR Blocks', type: 'crypto', category: 'primitives', func: xor_blocks, params: ['operandB'] },
  { id: 'feistel_round', name: 'Feistel Round', type: 'crypto', category: 'primitives', func: feistel_round, params: ['roundKey', 'feistelFunc'] },
  { id: 'feistel_round_inverse', name: 'Feistel Round (inverse)', type: 'crypto', category: 'primitives', func: feistel_round_inverse, params: ['roundKey', 'feistelFunc'] },
  { id: 'split_blocks', name: 'Split Into Blocks', type: 'crypto', category: 'primitives', func: split_blocks, params: ['splitBlockSize'] },
  { id: 'join_blocks', name: 'Join Blocks', type: 'crypto', category: 'primitives', func: join_blocks, params: [] },
  { id: 'pad_pkcs7', name: 'Pad PKCS#7', type: 'crypto', category: 'primitives', func: pad_pkcs7, params: ['padBlockSize'] },
  { id: 'unpad_pkcs7', name: 'Unpad PKCS#7', type: 'crypto', category: 'primitives', func: unpad_pkcs7, params: ['padBlockSize'] },
  { id: 'pad_iso7816', name: 'Pad ISO 7816-4', type: 'crypto', category: 'primitives', func: pad_iso7816, params: ['padBlockSize'] },
  { id: 'unpad_iso7816', name: 'Unpad ISO 7816-4', type: 'crypto', category: 'primitives', func: unpad_iso7816, params: [] },
  { id: 'pad_zero', name: 'Pad Zero', type: 'crypto', category: 'primitives', func: pad_zero, params: ['padBlockSize'] },
  { id: 'unpad_zero', name: 'Unpad Zero', type: 'crypto', category: 'primitives', func: unpad_zero, params: [] },
  { id: 'pad_ansix923', name: 'Pad ANSI X9.23', type: 'crypto', category: 'primitives', func: pad_ansix923, params: ['padBlockSize'] },
  { id: 'unpad_ansix923', name: 'Unpad ANSI X9.23', type: 'crypto', category: 'primitives', func: unpad_ansix923, params: ['padBlockSize'] },

  // ===== BINARY / BIT-LEVEL BUILDING BLOCKS =====
  // Width-aware bit transforms; complement (do not duplicate) the bitwise.js ops.
  { id: 'bit_reverse', name: 'Bit Reverse', type: 'bitwise', category: 'binary_ops', func: bit_reverse, params: [] },
  { id: 'nibble_swap', name: 'Nibble Swap', type: 'bitwise', category: 'binary_ops', func: nibble_swap, params: [] },
  { id: 'byte_reverse', name: 'Byte Reverse (endianness)', type: 'bitwise', category: 'binary_ops', func: byte_reverse, params: [] },
  { id: 'rotate_bits_left', name: 'Rotate Bits Left (width)', type: 'bitwise', category: 'binary_ops', func: rotate_bits_left, params: ['rotateAmount', 'bitWidth'] },
  { id: 'rotate_bits_right', name: 'Rotate Bits Right (width)', type: 'bitwise', category: 'binary_ops', func: rotate_bits_right, params: ['rotateAmount', 'bitWidth'] },
  { id: 'popcount', name: 'Popcount', type: 'bitwise', category: 'binary_ops', func: popcount, params: [] },
  { id: 'parity', name: 'Parity Bit', type: 'bitwise', category: 'binary_ops', func: parity, params: [] },
  { id: 'gray_encode', name: 'Gray Encode', type: 'bitwise', category: 'binary_ops', func: gray_encode, params: [] },
  { id: 'gray_decode', name: 'Gray Decode', type: 'bitwise', category: 'binary_ops', func: gray_decode, params: [] },
  { id: 'bytes_to_bits', name: 'Bytes to Bits', type: 'bitwise', category: 'binary_ops', func: bytes_to_bits, params: [] },
  { id: 'bits_to_bytes', name: 'Bits to Bytes', type: 'bitwise', category: 'binary_ops', func: bits_to_bytes, params: [] },
  { id: 'pack_bits', name: 'Pack Bits (symbols)', type: 'bitwise', category: 'binary_ops', func: pack_bits, params: ['bitsPerSymbol'] },
  { id: 'unpack_bits', name: 'Unpack Bits (symbols)', type: 'bitwise', category: 'binary_ops', func: unpack_bits, params: ['bitsPerSymbol'] },
  { id: 'interleave', name: 'Interleave (block)', type: 'bitwise', category: 'binary_ops', func: interleave, params: ['interleaveColumns'] },
  { id: 'deinterleave', name: 'Deinterleave (block)', type: 'bitwise', category: 'binary_ops', func: deinterleave, params: ['interleaveColumns'] },
  { id: 'bitwise_concat', name: 'Bitwise Concat', type: 'bitwise', category: 'binary_ops', func: bitwise_concat, params: ['operandB'] },

  // Hash dictionary attack (replaces the old HashCracker tab; built-in or custom wordlist)
  { id: 'crack_hash', name: 'Crack Hash (dictionary)', type: 'password_cracking', category: 'password_cracking', func: crackHash, params: ['wordlistName', 'wordlist', 'hashType', 'rules'] },
  { id: 'verify_password_hash', name: 'Verify Password Hash', type: 'password_cracking', category: 'password_cracking', func: (input, storedHash) => verifyPasswordHash(input, storedHash), params: ['storedHash'] },

  // Archive password cracking
  { id: 'crack_7z_password', name: 'Crack 7z Password', type: 'password_cracking', category: 'password_cracking', func: crack7zPassword, params: ['wordlist', 'maxAttempts', 'wordlistName'] },
  { id: 'crack_zip_password', name: 'Crack ZIP Password', type: 'password_cracking', category: 'password_cracking', func: crackZipPassword, params: ['wordlist', 'maxAttempts', 'wordlistName'] },
  { id: 'crack_pdf_password', name: 'Crack PDF Password', type: 'password_cracking', category: 'password_cracking', func: crackPdfPassword, params: ['wordlist', 'maxAttempts', 'wordlistName'] },
  
  // Base decoders
  { id: 'url_decode', name: 'URL Decode', type: 'decode', category: 'base', func: decoders.base.decodeUrl },
  { id: 'xml_decode', name: 'XML Decode', type: 'decode', category: 'base', func: decoders.base.decodeXml },
  { id: 'base64_decode', name: 'Base64 Decode', type: 'decode', category: 'base', func: decoders.base.decodeBase64 },
  { id: 'base64_url_decode', name: 'Base64 URL Decode', type: 'decode', category: 'base', func: decoders.base.decodeBase64Url },
  { id: 'hex_decode', name: 'Hex Decode', type: 'decode', category: 'base', func: decoders.base.decodeHex },
  { id: 'ascii_hex_decode', name: 'ASCII Hex Decode', type: 'decode', category: 'base', func: decoders.base.decodeAsciiHex },
  { id: 'octal_decode', name: 'Octal Decode', type: 'decode', category: 'base', func: decoders.base.decodeOctal },
  { id: 'binary_decode', name: 'Binary Decode', type: 'decode', category: 'base', func: decoders.base.decodeBinary },
  { id: 'base32_decode', name: 'Base32 Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase32 },
  
  // Extended Base Decoders
  { id: 'base16_decode', name: 'Base16 Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase16 },
  { id: 'base32_hex_decode', name: 'Base32 Hex Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase32Hex },
  { id: 'base32_z_decode', name: 'Base32 Z-Base Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase32Z },
  { id: 'base36_decode', name: 'Base36 Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase36 },
  { id: 'base58_decode', name: 'Base58 Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase58 },
  { id: 'base62_decode', name: 'Base62 Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase62 },
  { id: 'base64_safe_decode', name: 'Base64 URL Safe Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase64Safe },
  { id: 'base64_no_padding_decode', name: 'Base64 No Padding Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase64NoPadding },
  { id: 'base91_decode', name: 'Base91 Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBase91 },
  { id: 'basex_decode', name: 'BaseX (Custom) Decode', type: 'decode', category: 'base_extended', func: decoders.base_extended.decodeBaseX, params: ['alphabet'] },
  
  // Binary decoders
  { id: 'binary_spaced_decode', name: 'Binary (Spaced) Decode', type: 'decode', category: 'binary', func: decoders.binary.decodeBinarySpaced },
  { id: 'binary_packed_decode', name: 'Binary (Packed) Decode', type: 'decode', category: 'binary', func: decoders.binary.decodeBinaryPacked },
  
  // Decimal decoders
  { id: 'decimal_decode', name: 'Decimal (Spaced) Decode', type: 'decode', category: 'decimal', func: decoders.decimal.decodeDecimal },
  { id: 'decimal_packed_decode', name: 'Decimal (Comma) Decode', type: 'decode', category: 'decimal', func: decoders.decimal.decodeDecimalPacked },
  
  // Serialization decoders
  { id: 'ascii85_decode', name: 'ASCII85 Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeAscii85 },
  { id: 'uudecode', name: 'UUdecode', type: 'decode', category: 'serialization', func: decoders.serialization.uudecode },
  { id: 'ydecode', name: 'yEnc Decode', type: 'decode', category: 'serialization', func: decoders.serialization.yDecodeText },
  { id: 'asn1_der_decode', name: 'ASN.1 DER Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeAsn1Der },
  { id: 'bencode_decode', name: 'Bencode Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeBencode },
  { id: 'messagepack_decode', name: 'MessagePack Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeMessagePack },
  { id: 'cbor_decode', name: 'CBOR Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeCbor },
  { id: 'plist_decode', name: 'Property List Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodePlist },
  { id: 'bson_decode', name: 'BSON Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeBson },
  { id: 'amf0_decode', name: 'AMF0 Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeAmf0 },
  { id: 'amf3_decode', name: 'AMF3 Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeAmf3 },
  { id: 'avro_decode', name: 'Avro Decode', type: 'decode', category: 'serialization', func: decoders.serialization.decodeAvro },
  
  // Advanced decoders
  { id: 'double_url_decode', name: 'Double URL Decode', type: 'decode', category: 'url', func: decoders.url.decodeDoubleUrl },
  { id: 'triple_url_decode', name: 'Triple URL Decode', type: 'decode', category: 'url', func: decoders.url.decodeTripleUrl },
  { id: 'unicode_decode', name: 'Unicode Escape Decode', type: 'decode', category: 'unicode', func: decoders.unicode.decodeUnicodeEscape },
  { id: 'zalgo_decode', name: 'Zalgo Decode', type: 'decode', category: 'unicode', func: decoders.unicode.decodeZalgo },
  { id: 'homograph_decode', name: 'Homograph Decode', type: 'decode', category: 'unicode', func: decoders.unicode.decodeHomograph },
  { id: 'html_entities_decode', name: 'HTML Entities Decode', type: 'decode', category: 'html', func: decoders.html.decodeHtmlEntities },
  { id: 'js_decode', name: 'JavaScript String Decode', type: 'decode', category: 'javascript', func: decoders.javascript.decodeJsString },
  { id: 'js_fromcharcode_decode', name: 'JS String.fromCharCode Decode', type: 'decode', category: 'javascript', func: decodeJsFromCharCode },
  { id: 'sql_decode', name: 'SQL String Decode', type: 'decode', category: 'sql', func: decoders.sql.decodeSqlString },
  { id: 'php_decode', name: 'PHP String Decode', type: 'decode', category: 'php', func: decoders.php.decodePhpString },
  { id: 'ps_decode', name: 'PowerShell String Decode', type: 'decode', category: 'powershell', func: decoders.powershell.decodePowershellString },
  { id: 'ps_char_array_decode', name: 'PowerShell Char Array Decode', type: 'decode', category: 'powershell', func: decodePowershellCharArray },
  { id: 'powershell_encodedcommand_decode', name: 'PowerShell EncodedCommand Decode', type: 'decode', category: 'powershell', func: decodePowershellEncodedCommand, params: ['autoUnwrap'] },
  { id: 'invisible_decode', name: 'Remove Invisible Unicode', type: 'decode', category: 'advanced', func: decoders.unicode.decodeInvisibleUnicode },
  { id: 'null_decode', name: 'Remove Null Bytes (decoder)', type: 'decode', category: 'advanced', func: decoders.advanced.decodeNullByte },
  { id: 'crlf_decode', name: 'CRLF Decode', type: 'decode', category: 'advanced', func: decoders.advanced.decodeCrlf },
  { id: 'path_traversal_decode', name: 'Path Traversal Decode', type: 'decode', category: 'advanced', func: decoders.advanced.decodePathTraversal },

  // Variables and Sinks
  ...variableOperations,
  ...sinkOperations,
  ...unicodeOperations,
  
  // New operations (proper format)
  { id: 'encode_xxd', name: 'XXD Hexdump', type: 'encode', category: 'hex', func: encodeXxd, params: ['bytesPerLine', 'includeOffset', 'includeAscii', 'uppercase', 'groupSize'] },
  { id: 'decode_xxd', name: 'XXD Hexdump Parser', type: 'decode', category: 'hex', func: decodeXxd, params: ['strict', 'ignoreOffset'] },
  { id: 'parse_hexdump', name: 'Parse Hexdump', type: 'decode', category: 'hex', func: parseHexdump, params: ['format', 'extractHex', 'extractAscii'] },
  { id: 'generate_string', name: 'Generate String', type: 'generator', category: 'generator', func: generateString, params: ['length', 'charset', 'customCharset', 'seed', 'format'] },
  { id: 'find_pattern_offset', name: 'Find Pattern Offset', type: 'analysis', category: 'analysis', func: (input, searchString) => {
    const results = findPatternOffset(input, searchString);
    return results.map(r => `Offset: ${r.offset} | Pattern: ${r.pattern} | Hex: ${r.hex}${r.reversed ? ' (reversed)' : ''}`).join('\n');
  }, params: ['searchString'] },
  
  
  // Bitwise operations (simplified)
  { id: 'bitwise_xor', name: 'Bitwise XOR (repeating key, hex out)', type: 'arithmetic', category: 'arithmetic', func: xorBitwise, params: ['key', 'keyType', 'outputFormat'] },
  { id: 'bitwise_and', name: 'Bitwise AND (repeating key, hex out)', type: 'arithmetic', category: 'arithmetic', func: andBitwise, params: ['key', 'keyType', 'outputFormat'] },
  { id: 'bitwise_or', name: 'Bitwise OR (repeating key, hex out)', type: 'arithmetic', category: 'arithmetic', func: orBitwise, params: ['key', 'keyType', 'outputFormat'] },
  { id: 'bitwise_not', name: 'Bitwise NOT (hex out)', type: 'arithmetic', category: 'arithmetic', func: notBitwise, params: ['outputFormat'] },
  { id: 'bit_shift_left', name: 'Byte Shift Left (hex out)', type: 'arithmetic', category: 'arithmetic', func: shiftLeft, params: ['shifts', 'outputFormat'] },
  { id: 'bit_shift_right', name: 'Byte Shift Right (hex out)', type: 'arithmetic', category: 'arithmetic', func: shiftRight, params: ['shifts', 'outputFormat'] },
  { id: 'bit_rotate_left', name: 'Byte Rotate Left (hex out)', type: 'arithmetic', category: 'arithmetic', func: rotateLeft, params: ['shifts', 'outputFormat'] },
  { id: 'bit_rotate_right', name: 'Byte Rotate Right (hex out)', type: 'arithmetic', category: 'arithmetic', func: rotateRight, params: ['shifts', 'outputFormat'] },
  { id: 'xor_brute_force', name: 'XOR Brute Force', type: 'arithmetic', category: 'arithmetic', func: xorBruteForce, params: ['maxKeyLength', 'outputFormat', 'minPrintable'] },

  // Text analysis operations
  { id: 'character_count', name: 'Character Count (length)', type: 'analysis', category: 'text_analysis', func: characterCount },
  { id: 'word_count', name: 'Word Count (length)', type: 'analysis', category: 'text_analysis', func: wordCount },

  // Enhanced Key Derivation Functions (fixed Web Crypto API compatibility)
  { id: 'hkdf_derive', name: 'HKDF Key Derivation', type: 'crypto', category: 'kdf', func: hkdfDerive, params: ['salt', 'info', 'length', 'hash', 'saltFormat', 'infoFormat'] },
  { id: 'pbkdf2_derive', name: 'PBKDF2 Key Derivation', type: 'crypto', category: 'kdf', func: pbkdf2Derive, params: ['salt', 'iterations', 'keyLength', 'hash', 'saltFormat'] },
  { id: 'scrypt_derive', name: 'scrypt Key Derivation', type: 'crypto', category: 'kdf', func: scryptDerive, params: ['salt', 'N', 'r', 'p', 'keyLength', 'saltFormat'] },
  { id: 'argon2_derive', name: 'Argon2 Key Derivation', type: 'crypto', category: 'kdf', func: argon2Derive, params: ['salt', 'iterations', 'memory', 'parallelism', 'keyLength', 'variant', 'saltFormat'] },

  // Advanced Encryption Algorithms (AEAD)
  { id: 'chacha20_poly1305_encrypt', name: 'ChaCha20-Poly1305 Encrypt', type: 'crypto', category: 'aead', func: chaCha20Poly1305Encrypt, params: ['key', 'nonce', 'associatedData', 'keyFormat', 'nonceFormat', 'aadFormat'] },
  { id: 'chacha20_poly1305_decrypt', name: 'ChaCha20-Poly1305 Decrypt', type: 'crypto', category: 'aead', func: chaCha20Poly1305Decrypt, params: ['key', 'nonce', 'associatedData', 'keyFormat', 'nonceFormat', 'aadFormat'] },
  { id: 'xchacha20_poly1305_encrypt', name: 'XChaCha20-Poly1305 Encrypt', type: 'crypto', category: 'aead', func: xChaCha20Poly1305Encrypt, params: ['key', 'nonce', 'associatedData', 'keyFormat', 'nonceFormat', 'aadFormat'] },
  { id: 'xchacha20_poly1305_decrypt', name: 'XChaCha20-Poly1305 Decrypt', type: 'crypto', category: 'aead', func: xChaCha20Poly1305Decrypt, params: ['key', 'nonce', 'associatedData', 'keyFormat', 'nonceFormat', 'aadFormat'] },
  { id: 'aes_siv_encrypt', name: 'AES-SIV Encrypt (RFC 5297)', type: 'crypto', category: 'aead', func: aesSivEncrypt, params: ['key', 'associatedData', 'keyFormat', 'aadFormat'] },
  { id: 'aes_siv_decrypt', name: 'AES-SIV Decrypt (RFC 5297)', type: 'crypto', category: 'aead', func: aesSivDecrypt, params: ['key', 'associatedData', 'keyFormat', 'aadFormat'] },
  { id: 'aes_gcm_siv_encrypt', name: 'AES-GCM-SIV Encrypt (RFC 8452)', type: 'crypto', category: 'aead', func: aesGcmSivEncrypt, params: ['key', 'nonce', 'associatedData', 'keyFormat', 'nonceFormat', 'aadFormat'] },
  { id: 'aes_gcm_siv_decrypt', name: 'AES-GCM-SIV Decrypt (RFC 8452)', type: 'crypto', category: 'aead', func: aesGcmSivDecrypt, params: ['key', 'nonce', 'associatedData', 'keyFormat', 'nonceFormat', 'aadFormat'] },
  { id: 'aes_key_wrap', name: 'AES Key Wrap (RFC 3394)', type: 'crypto', category: 'crypto', func: aesKeyWrap, params: ['kek', 'outputFormat'] },
  { id: 'aes_key_unwrap', name: 'AES Key Unwrap (RFC 3394)', type: 'crypto', category: 'crypto', func: aesKeyUnwrap, params: ['kek', 'outputFormat', 'wrappedFormat'] },

  // Enhanced Envelope Encryption (Hybrid RSA + AES)
  { id: 'enhanced_envelope_encrypt', name: 'Enhanced Envelope Encrypt', type: 'crypto', category: 'hybrid', func: enhancedEnvelopeEncrypt, params: ['publicKey', 'options'] },
  { id: 'enhanced_envelope_decrypt', name: 'Enhanced Envelope Decrypt', type: 'crypto', category: 'hybrid', func: enhancedEnvelopeDecrypt, params: ['privateKey', 'options'] },
  
  // Elliptic Curve Cryptography
  { id: 'ecdsa_sign', name: 'ECDSA Digital Signature', type: 'crypto', category: 'ecc', func: ecdsaSign, params: ['privateKey', 'curve', 'hash', 'format'] },
  { id: 'ecdh_key_agreement', name: 'ECDH Key Agreement', type: 'crypto', category: 'ecc', func: ecdhKeyAgreement, params: ['privateKey', 'publicKey', 'curve', 'keyLength', 'format'] },

  // Key and Certificate Formats (PEM/DER/JWK, X.509, PKCS#10)
  { id: 'pem_to_der', name: 'PEM to DER', type: 'utility', category: 'key_format', func: pemToDer, params: ['derOutputFormat'] },
  { id: 'der_to_pem', name: 'DER to PEM', type: 'utility', category: 'key_format', func: derToPem, params: ['pemLabel'] },
  { id: 'jwk_to_pem', name: 'JWK to PEM', type: 'utility', category: 'key_format', func: jwkToPem },
  { id: 'pem_to_jwk', name: 'PEM to JWK', type: 'utility', category: 'key_format', func: pemToJwk },
  { id: 'ssh_to_pem', name: 'SSH Key to PEM', type: 'utility', category: 'key_format', func: sshToPem, params: ['sshPemPart'] },
  { id: 'pem_to_ssh', name: 'PEM to SSH Key', type: 'utility', category: 'key_format', func: pemToSsh, params: ['sshComment', 'sshPemPart'] },
  { id: 'x509_parse', name: 'X.509 Certificate Parser', type: 'utility', category: 'key_format', func: x509Parse },
  { id: 'csr_parse', name: 'PKCS#10 CSR Parser', type: 'utility', category: 'key_format', func: csrParse },
  { id: 'rsa_key_parse', name: 'RSA Key Parser', type: 'utility', category: 'key_format', func: rsaKeyParse },
  { id: 'ec_key_parse', name: 'EC Key Parser', type: 'utility', category: 'key_format', func: ecKeyParse },

  // Cryptographic Analysis
  { id: 'analyze_entropy', name: 'Entropy Analysis', type: 'analysis', category: 'crypto_analysis', func: (input) => JSON.stringify(analyzeEntropy(input), null, 2) },
  { id: 'analyze_key_strength', name: 'Key Strength Analysis', type: 'analysis', category: 'crypto_analysis', func: (input) => JSON.stringify(analyzeKeyStrength(input), null, 2) },

  // Number and Base Conversions
  { id: 'string_to_number', name: 'String to Number', type: 'conversion', category: 'conversions', func: stringToNumber },
  { id: 'hex_to_number', name: 'Hex to Number', type: 'conversion', category: 'conversions', func: hexToNumber },
  { id: 'number_to_hex', name: 'Number to Hex', type: 'conversion', category: 'conversions', func: numberToHex, params: ['uppercase'] },
  { id: 'number_to_base', name: 'Number to Base', type: 'conversion', category: 'conversions', func: numberToBase, params: ['base'] },
  { id: 'base_to_number', name: 'Base to Number', type: 'conversion', category: 'conversions', func: baseToNumber, params: ['fromBase'] },
  { id: 'extract_number', name: 'Extract Number from Text', type: 'conversion', category: 'conversions', func: extractNumber },
  { id: 'hex_to_ascii', name: 'Hex to ASCII', type: 'conversion', category: 'conversions', func: hexToAscii },
  { id: 'ascii_to_hex', name: 'ASCII to Hex', type: 'conversion', category: 'conversions', func: asciiToHex, params: ['uppercase'] },
  { id: 'binary_to_decimal', name: 'Binary to Decimal', type: 'conversion', category: 'conversions', func: binaryToDecimal },
  { id: 'binary_to_hex', name: 'Binary to Hexadecimal', type: 'conversion', category: 'conversions', func: binaryToHex, params: ['uppercase'] },
  { id: 'hex_to_binary', name: 'Hexadecimal to Binary', type: 'conversion', category: 'conversions', func: hexToBinary },
  { id: 'number_to_encodings', name: 'Number to Unicode / Multi-Encoding', type: 'conversion', category: 'conversions', func: numberToEncodings, params: ['numberBase'] },

  // Bitwise Arithmetic (ADD/SUB)
  { id: 'add_bitwise', name: 'ADD', type: 'bitwise', category: 'bitwise_arithmetic', func: (input, key, format) => { const r = bitwiseADD(input, key, format || 'auto'); return r.hex || r.error; }, params: ['key', 'format'] },
  { id: 'sub_bitwise', name: 'SUB', type: 'bitwise', category: 'bitwise_arithmetic', func: (input, key, format) => { const r = bitwiseSUB(input, key, format || 'auto'); return r.hex || r.error; }, params: ['key', 'format'] },

  // Flow Control
  { id: 'fork', name: 'Fork', type: 'flow', category: 'flow_control', func: (input, splitDelimiter, mergeDelimiter) => fork(input, splitDelimiter || '\\n', mergeDelimiter || '\\n'), params: ['splitDelimiter', 'mergeDelimiter'] },
  { id: 'merge', name: 'Merge', type: 'flow', category: 'flow_control', func: (input, delimiter) => merge(input, delimiter || '\\n'), params: ['delimiter'] },
  { id: 'comment', name: 'Comment', type: 'flow', category: 'flow_control', func: comment },
  { id: 'reverse_string', name: 'Reverse', type: 'flow', category: 'flow_control', func: reverseStr },
  { id: 'take_chars', name: 'Take', type: 'flow', category: 'flow_control', func: (input, count, fromEnd) => take(input, intOrD(count, 10), fromEnd === 'true'), params: ['count', 'fromEnd'] },
  { id: 'drop_chars', name: 'Drop', type: 'flow', category: 'flow_control', func: (input, count, fromEnd) => drop(input, parseInt(count) || 0, fromEnd === 'true'), params: ['count', 'fromEnd'] },
  { id: 'head_lines', name: 'Head', type: 'flow', category: 'flow_control', func: (input, n) => head(input, intOrD(n, 10)), params: ['n'] },
  { id: 'tail_lines', name: 'Tail', type: 'flow', category: 'flow_control', func: (input, n) => tail(input, intOrD(n, 10)), params: ['n'] },
  { id: 'filter_lines', name: 'Filter', type: 'flow', category: 'flow_control', func: (input, regex, invert) => filter(input, regex || '.', invert === 'true'), params: ['regex', 'invert'] },
  { id: 'sort_lines', name: 'Sort', type: 'flow', category: 'flow_control', func: (input, sortMode, reverse, sortUniqueFlag, sortIgnoreCase, sortField, sortFieldSep, sortStable, sortSeed, delimiter) => sortLines(input, { mode: sortMode || 'lexical', reverse, unique: sortUniqueFlag, ignoreCase: sortIgnoreCase, field: sortField, fieldSep: sortFieldSep, stable: sortStable, seed: sortSeed, delimiter }), params: ['sortMode', 'reverse', 'sortUniqueFlag', 'sortIgnoreCase', 'sortField', 'sortFieldSep', 'sortStable', 'sortSeed', 'delimiter'] },
  { id: 'unique_lines', name: 'Unique (uniq)', type: 'flow', category: 'flow_control', func: (input, uniqCount, uniqRepeated, uniqUniqueOnly, uniqIgnoreCase, uniqSkipFields, uniqSkipChars, presort, delimiter) => uniqLines(input, { count: uniqCount, repeated: uniqRepeated, uniqueOnly: uniqUniqueOnly, ignoreCase: uniqIgnoreCase, skipFields: uniqSkipFields, skipChars: uniqSkipChars, presort, delimiter }), params: ['uniqCount', 'uniqRepeated', 'uniqUniqueOnly', 'uniqIgnoreCase', 'uniqSkipFields', 'uniqSkipChars', 'presort', 'delimiter'] },

  // Security Operations
  { id: 'defang_url', name: 'Defang URL', type: 'encode', category: 'security', func: defangUrl },
  { id: 'refang_url', name: 'Refang URL', type: 'decode', category: 'security', func: refangUrl },
  { id: 'defang_ip', name: 'Defang IP', type: 'encode', category: 'security', func: defangIp },
  { id: 'refang_ip', name: 'Refang IP', type: 'decode', category: 'security', func: refangIp },
  { id: 'jwt_decode', name: 'JWT Decode', type: 'decode', category: 'security', func: jwtDecode },
  { id: 'jwt_sign', name: 'JWT Sign / Encode', type: 'crypto', category: 'security', func: jwtSign, params: ['jwtSecret', 'jwtAlgorithm', 'jwtHeader', 'keyPassphrase'], keyUse: { jwtSecret: 'private' } },
  { id: 'jwt_verify', name: 'JWT Verify', type: 'crypto', category: 'security', func: jwtVerify, params: ['jwtSecret'], keyUse: { jwtSecret: 'public' } },
  { id: 'jwt_attack_none', name: 'JWT Attack: alg=none', type: 'crypto', category: 'security', func: jwtAttackNone },
  { id: 'jwt_attack_alg_confusion', name: 'JWT Attack: HS/RS confusion', type: 'crypto', category: 'security', func: jwtAttackAlgConfusion, params: ['jwtPublicKey'], keyUse: { jwtPublicKey: 'public' } },
  { id: 'jwt_attack_kid_injection', name: 'JWT Attack: kid injection', type: 'crypto', category: 'security', func: jwtAttackKidInjection, params: ['jwtSecret'] },
  { id: 'jwt_attack_jwk_injection', name: 'JWT Attack: jwk/jku injection', type: 'crypto', category: 'security', func: jwtAttackJwkInjection, params: ['jkuUrl'] },
  { id: 'jwt_crack_secret', name: 'JWT Crack HMAC Secret', type: 'crypto', category: 'security', func: jwtCrackSecret, params: ['jwtWordlist', 'jwtWordlistName'] },
  { id: 'jwt_tamper_claims', name: 'JWT Tamper Claims', type: 'crypto', category: 'security', func: jwtTamperClaims, params: ['jwtClaims'] },
  { id: 'jwt_attack_jku_x5u', name: 'JWT jku/x5u Injection', type: 'crypto', category: 'security', func: jwtAttackJkuX5u, params: ['jkuUrl'] },
  { id: 'jwt_attack_psychic_signature', name: 'JWT Psychic Signature', type: 'crypto', category: 'security', func: jwtAttackPsychicSignature },
  { id: 'jwt_attack_crit', name: 'JWT crit Abuse', type: 'crypto', category: 'security', func: jwtAttackCrit, params: ['jwtSecret'] },
  { id: 'jwt_attack_duplicate_keys', name: 'JWT Duplicate-Key Differential', type: 'crypto', category: 'security', func: jwtAttackDuplicateKeys, params: ['jwtSecret'] },
  { id: 'jwt_attack_kid_sql', name: 'JWT kid SQLi (returns key)', type: 'crypto', category: 'security', func: jwtAttackKidSql, params: ['jwtKnownKey'] },
  { id: 'generate_totp', name: 'Generate TOTP', type: 'crypto', category: 'security', func: totpOperation, params: ['period', 'digits', 'algorithm', 'timestamp', 'totpSecretFormat', 'totpOutputStyle'] },
  { id: 'generate_hotp', name: 'Generate HOTP', type: 'crypto', category: 'security', func: hotpOperation, params: ['counter', 'digits', 'algorithm', 'totpSecretFormat'] },
  { id: 'generate_uuid', name: 'Generate UUID v4', type: 'encode', category: 'security', func: () => generateUUID('v4') },

  // Invisible-Unicode / text steganography (malware + LLM prompt-injection relevant; defensive decoding)
  { id: 'vs_smuggle_encode', name: 'Variation-Selector Smuggle (encode)', type: 'encode', category: 'stego', func: vsSmuggleEncode, params: ['vsBaseChar'] },
  { id: 'vs_smuggle_decode', name: 'Variation-Selector Smuggle (decode)', type: 'decode', category: 'stego', func: vsSmuggleDecode },
  { id: 'unicode_tags_encode', name: 'Unicode Tags ASCII Smuggle (encode)', type: 'encode', category: 'stego', func: unicodeTagsEncode },
  { id: 'unicode_tags_decode', name: 'Unicode Tags ASCII Smuggle (decode)', type: 'decode', category: 'stego', func: unicodeTagsDecode },
  { id: 'zero_width_encode', name: 'Zero-Width Binary (encode)', type: 'encode', category: 'stego', func: zeroWidthEncode, params: ['zwCover'] },
  { id: 'zero_width_decode', name: 'Zero-Width Binary (decode)', type: 'decode', category: 'stego', func: zeroWidthDecode },
  { id: 'bidi_trojan_detect', name: 'Trojan Source / Bidi Control Detector', type: 'analysis', category: 'stego', func: bidiTrojanDetect },
  { id: 'confusables_detect', name: 'Homoglyph / Confusables Detector', type: 'analysis', category: 'stego', func: confusablesDetect, params: ['confusablesOutput'] },
  { id: 'unicode_stego_detect', name: 'Invisible-Unicode Auto-Detect', type: 'analysis', category: 'stego', func: unicodeStegoDetect },

  // Language Encodings
  { id: 'morse_encode', name: 'Morse Code Encode', type: 'encode', category: 'language', func: morseEncode },
  { id: 'morse_decode', name: 'Morse Code Decode', type: 'decode', category: 'language', func: morseDecode },
  { id: 'braille_encode', name: 'Braille Encode', type: 'encode', category: 'language', func: brailleEncode },
  { id: 'braille_decode', name: 'Braille Decode', type: 'decode', category: 'language', func: brailleDecode },
  { id: 'nato_encode', name: 'NATO Phonetic Encode', type: 'encode', category: 'language', func: natoEncode },
  { id: 'nato_decode', name: 'NATO Phonetic Decode', type: 'decode', category: 'language', func: natoDecode },
  { id: 'tap_encode', name: 'Tap Code Encode', type: 'encode', category: 'language', func: tapEncode },
  { id: 'tap_decode', name: 'Tap Code Decode', type: 'decode', category: 'language', func: tapDecode },
  { id: 'quoted_printable_encode', name: 'Quoted Printable Encode', type: 'encode', category: 'language', func: quotedPrintableEncode },
  { id: 'quoted_printable_decode', name: 'Quoted Printable Decode', type: 'decode', category: 'language', func: quotedPrintableDecode },

  // Hash Functions (CRC, SHAKE)
  { id: 'crc32', name: 'CRC-32', type: 'hash', category: 'checksum', func: hashCrc32 },
  { id: 'crc16', name: 'CRC-16', type: 'hash', category: 'checksum', func: crc16 },
  { id: 'crc8', name: 'CRC-8', type: 'hash', category: 'checksum', func: crc8 },
  // ===== CRC catalogue + GOST family + Generate All Hashes (crc/misc agent) =====
  { id: 'crc', name: 'CRC (parametric)', type: 'hash', category: 'checksum', func: crcParametric, params: ['crcPreset', 'crcWidth', 'crcPoly', 'crcInit', 'crcRefIn', 'crcRefOut', 'crcXorOut'] },
  { id: 'generate_all_hashes', name: 'Generate All Hashes', type: 'hash', category: 'hash', func: async (input) => {
      const rows = [];
      const add = async (name, p) => { try { rows.push([name, String(await p)]); } catch (e) { rows.push([name, '(error: ' + e.message + ')']); } };
      await add('MD5', hashes.hashMd5(input));
      await add('SHA1', hashes.hashSha1(input));
      await add('SHA256', hashes.hashSha256(input));
      await add('SHA384', hashes.hashSha384(input));
      await add('SHA512', hashes.hashSha512(input));
      await add('SHA3-256', hashSha3_256(input));
      await add('SHA3-512', hashSha3_512(input));
      await add('BLAKE2b', hashBlake2b(input, 64));
      await add('RIPEMD-160', hashRipemd160(input));
      await add('SM3', hashSm3(input));
      await add('Whirlpool', hashWhirlpool(input));
      await add('Tiger', hashTiger(input));
      await add('CRC-32', hashCrc32(input));
      await add('Streebog-256', streebog256(input));
      const w = rows.reduce((m, r) => Math.max(m, r[0].length), 0);
      return rows.map(([n, v]) => n.padEnd(w) + '  ' + v).join('\n');
    } },
  { id: 'streebog256', name: 'Streebog-256 (GOST R 34.11-2012)', type: 'hash', category: 'hash', func: streebog256 },
  { id: 'streebog512', name: 'Streebog-512 (GOST R 34.11-2012)', type: 'hash', category: 'hash', func: streebog512 },
  { id: 'gost_magma_encrypt', name: 'Magma Encrypt (GOST 28147-89)', type: 'cipher', category: 'cipher', func: gost_magma_encrypt, params: ['key'] },
  { id: 'gost_magma_decrypt', name: 'Magma Decrypt (GOST 28147-89)', type: 'cipher', category: 'cipher', func: gost_magma_decrypt, params: ['key'] },
  { id: 'kuznyechik_encrypt', name: 'Kuznyechik Encrypt (GOST R 34.12-2015)', type: 'cipher', category: 'cipher', func: kuznyechik_encrypt, params: ['key'] },
  { id: 'kuznyechik_decrypt', name: 'Kuznyechik Decrypt (GOST R 34.12-2015)', type: 'cipher', category: 'cipher', func: kuznyechik_decrypt, params: ['key'] },
  // ===== Date utilities + perms/oid/set/stats (crc/misc agent) =====
  { id: 'date_translate', name: 'Translate DateTime Format', type: 'transform', category: 'datetime', func: dateTranslate, params: ['dateTargetFormat', 'dateTimezone'] },
  { id: 'date_delta', name: 'DateTime Delta', type: 'transform', category: 'datetime', func: dateDelta, params: ['dateDelta'] },
  { id: 'date_diff', name: 'DateTime Difference', type: 'analysis', category: 'datetime', func: dateDiff, params: ['dateOther'] },
  { id: 'parse_unix_permissions', name: 'Parse UNIX file permissions', type: 'transform', category: 'utility', func: parseUnixPermissions, params: ['permMode'] },
  { id: 'parse_oid', name: 'Parse OID', type: 'analysis', category: 'utility', func: parseOid },
  { id: 'oid_encode', name: 'OID to DER', type: 'transform', category: 'utility', func: oidEncode },
  { id: 'oid_decode', name: 'DER to OID', type: 'transform', category: 'utility', func: oidDecode },
  { id: 'set_ops', name: 'Set Operations', type: 'transform', category: 'utility', func: setOps, params: ['setOperation', 'setB'] },
  { id: 'bytes_slice', name: 'Bytes: Slice', type: 'transform', category: 'utility', func: bytesSlice, params: ['sliceOffset', 'sliceLength'] },
  { id: 'bytes_concat', name: 'Bytes: Concatenate', type: 'transform', category: 'utility', func: bytesConcat, params: ['concatValue', 'concatFormat', 'concatPosition'] },
  { id: 'statistics', name: 'Data Statistics', type: 'analysis', category: 'utility', func: statistics, params: ['statMode'] },
  { id: 'shake128', name: 'SHAKE-128', type: 'hash', category: 'hash_advanced', func: (input, outputLength) => hashShake128(input, minIntOrD(outputLength, 32, 'Output length')), params: ['outputLength'] },
  { id: 'shake256', name: 'SHAKE-256', type: 'hash', category: 'hash_advanced', func: (input, outputLength) => hashShake256(input, minIntOrD(outputLength, 64, 'Output length')), params: ['outputLength'] },

  // PRNG / RNG
  { id: 'random_bytes', name: 'Random Bytes (CSPRNG)', type: 'generator', category: 'rng', func: (input, length, format) => generateRandomBytes(input, length || 32, format || 'hex'), params: ['length', 'format'] },
  { id: 'random_int', name: 'Random Integer', type: 'generator', category: 'rng', func: (input, min, max, count) => generateRandomInt(input, orD(min, 0), orD(max, 100), orD(count, 1)), params: ['min', 'max', 'count'] },
  { id: 'mersenne_twister', name: 'Mersenne Twister (MT19937)', type: 'generator', category: 'rng', func: (input, seed, count, format) => mersenneTwister(input, seed || 0, count, format || 'decimal'), params: ['seed', 'count', 'format'] },
  { id: 'lcg', name: 'Linear Congruential Generator', type: 'generator', category: 'rng', func: (input, seed, count, a, c, m) => lcg(input, orD(seed, 1), orD(count, 10), a, c, m), params: ['seed', 'count', 'a', 'c', 'm'] },
  { id: 'xorshift128', name: 'xorshift128+', type: 'generator', category: 'rng', func: (input, seed, count) => xorshift128plus(input, seed || 0, count), params: ['seed', 'count'] },
  { id: 'hmac_drbg', name: 'HMAC-DRBG', type: 'generator', category: 'rng', func: (input, seed, count, format) => hmacDrbg(input, seed || '', count, format || 'hex'), params: ['seed', 'count', 'format'] },

  // String Operations
  { id: 'find_replace', name: 'Find / Replace', type: 'transform', category: 'string', func: findReplace, params: ['find', 'replace', 'isRegex', 'replaceAll', 'caseInsensitive'],
    // old recipes: the flag was named after the JS global object (dev builds rewrote that name to globalThis)
    legacyParams: { ['glob' + 'al']: 'replaceAll', ['glob' + 'alThis']: 'replaceAll' } },
  { id: 'remove_whitespace', name: 'Remove Whitespace', type: 'transform', category: 'string', func: removeWhitespace, params: ['spaces', 'tabs', 'newlines'] },
  { id: 'remove_null_bytes', name: 'Remove Null Bytes', type: 'transform', category: 'string', func: removeNullBytes },
  { id: 'remove_non_printable', name: 'Remove Non-Printable', type: 'transform', category: 'string', func: removeNonPrintable },
  { id: 'pad_string', name: 'Pad String', type: 'transform', category: 'string', func: padString, params: ['length', 'char', 'position'] },
  { id: 'truncate_string', name: 'Truncate', type: 'transform', category: 'string', func: truncate, params: ['length', 'suffix'] },
  { id: 'count_occurrences', name: 'Count Occurrences', type: 'analysis', category: 'string', func: countOccurrences, params: ['search'] },
  { id: 'split_string', name: 'Split', type: 'transform', category: 'string', func: splitString, params: ['delimiter', 'index'] },
  { id: 'substring_op', name: 'Substring', type: 'transform', category: 'string', func: substring, params: ['start', 'end'] },
  { id: 'repeat_string', name: 'Repeat', type: 'transform', category: 'string', func: repeatString, params: ['count', 'separator'] },
  { id: 'to_upper', name: 'To Upper Case', type: 'transform', category: 'string', func: toUpperCase },
  { id: 'to_lower', name: 'To Lower Case', type: 'transform', category: 'string', func: toLowerCase },
  { id: 'to_title', name: 'To Title Case', type: 'transform', category: 'string', func: toTitleCase },
  { id: 'to_camel', name: 'To camelCase', type: 'transform', category: 'string', func: toCamelCase },
  { id: 'to_snake', name: 'To snake_case', type: 'transform', category: 'string', func: toSnakeCase },
  { id: 'to_kebab', name: 'To kebab-case', type: 'transform', category: 'string', func: toKebabCase },
  { id: 'add_line_numbers', name: 'Add Line Numbers', type: 'transform', category: 'string', func: addLineNumbers, params: ['start', 'separator'] },
  { id: 'remove_line_numbers', name: 'Remove Line Numbers', type: 'transform', category: 'string', func: removeLineNumbers },
  { id: 'escape_string', name: 'Escape String', type: 'encode', category: 'string', func: escapeString },
  { id: 'unescape_string', name: 'Unescape String', type: 'decode', category: 'string', func: unescapeString },
  { id: 'diff_strings', name: 'Diff', type: 'analysis', category: 'string', func: diffStrings, params: ['compare'] },

  // Linux Text Operations
  { id: 'grep', name: 'Grep', type: 'transform', category: 'text', func: grepLines, params: ['pattern', 'invert', 'ignoreCase', 'count', 'lineNumbers'] },
  { id: 'sed_op', name: 'Sed (Find/Replace)', type: 'transform', category: 'text', func: sed, params: ['expression'] },
  { id: 'cut_op', name: 'Cut (Fields)', type: 'transform', category: 'text', func: cut, params: ['delimiter', 'fields', 'outputDelimiter'] },
  { id: 'tr_op', name: 'Tr (Translate)', type: 'transform', category: 'text', func: tr, params: ['from', 'to', 'delete', 'squeeze'] },
  { id: 'wc_op', name: 'Wc (Count)', type: 'analysis', category: 'text', func: (input, mode) => wc(input, mode || 'all'), params: ['mode'] },
  { id: 'awk_op', name: 'Awk (Fields)', type: 'transform', category: 'text', func: awk, params: ['expression', 'fieldSeparator', 'outputSeparator'] },
  { id: 'tac_op', name: 'Tac (Reverse Lines)', type: 'transform', category: 'text', func: tac },
  { id: 'rev_op', name: 'Rev (Reverse Chars)', type: 'transform', category: 'text', func: rev },
  { id: 'fold_op', name: 'Fold (Wrap Lines)', type: 'transform', category: 'text', func: (input, width) => fold(input, minIntOrD(width, 80, 'Width')), params: ['width'] },
  { id: 'expand_tabs', name: 'Expand Tabs', type: 'transform', category: 'text', func: (input, tabWidth) => expandTabs(input, minIntOrD(tabWidth, 4, 'Tab width', 0)), params: ['tabWidth'] },
  { id: 'unexpand_tabs', name: 'Unexpand (Spaces to Tabs)', type: 'transform', category: 'text', func: (input, tabWidth) => unexpandTabs(input, minIntOrD(tabWidth, 4, 'Tab width')), params: ['tabWidth'] },
  { id: 'nl_op', name: 'Number Lines', type: 'transform', category: 'text', func: (input, format, startNum) => nl(input, format || '%6d\t', orD(startNum, 1)), params: ['format', 'startNum'] },
  { id: 'colrm_op', name: 'Remove Columns', type: 'transform', category: 'text', func: (input, startCol, endCol) => colrm(input, orD(startCol, 1), endCol), params: ['startCol', 'endCol'] },
  { id: 'regex_extract', name: 'Regex Extract', type: 'extraction', category: 'text', func: regexExtract, params: ['pattern', 'group'] },
  { id: 'squeeze_blanks', name: 'Squeeze Blank Lines', type: 'transform', category: 'text', func: squeezeBlankLines },
  { id: 'strip_whitespace', name: 'Strip Whitespace', type: 'transform', category: 'text', func: stripWhitespace, params: ['leading', 'trailing'] },
  { id: 'join_lines', name: 'Join Lines', type: 'transform', category: 'text', func: (input, separator) => joinLines(input, separator || ' '), params: ['separator'] },
  { id: 'prepend_lines', name: 'Prepend to Lines', type: 'transform', category: 'text', func: (input, prefix) => prependLines(input, prefix || ''), params: ['prefix'] },
  { id: 'append_lines', name: 'Append to Lines', type: 'transform', category: 'text', func: (input, suffix) => appendLines(input, suffix || ''), params: ['suffix'] },
  { id: 'paste_op', name: 'Paste (Merge Columns)', type: 'transform', category: 'text', func: (input, delimiter) => paste(input, delimiter || '\t'), params: ['delimiter'] },

  // Coreutils text suite (comm / column / shuf / seq / fmt / pr / tsort / split / od / basename / dirname / numfmt / factor)
  { id: 'comm_op', name: 'Comm (Compare Sorted)', type: 'analysis', category: 'text', func: (input, input2, commSuppress1, commSuppress2, commSuppress3, commIgnoreCase) => comm(input, input2, commSuppress1, commSuppress2, commSuppress3, commIgnoreCase), params: ['input2', 'commSuppress1', 'commSuppress2', 'commSuppress3', 'commIgnoreCase'] },
  { id: 'column_op', name: 'Column (Table)', type: 'transform', category: 'text', func: (input, colDelimiter, colOutputSep) => column(input, colDelimiter, colOutputSep), params: ['colDelimiter', 'colOutputSep'] },
  { id: 'shuf_op', name: 'Shuf (Shuffle Lines)', type: 'transform', category: 'text', func: (input, shufSeed, shufCount) => shuf(input, shufSeed, shufCount), params: ['shufSeed', 'shufCount'] },
  { id: 'seq_op', name: 'Seq (Number Sequence)', type: 'generator', category: 'text', func: (input, seqFirst, seqLast, seqStep, seqSep) => seq(input, seqFirst, seqLast, seqStep, seqSep), params: ['seqFirst', 'seqLast', 'seqStep', 'seqSep'] },
  { id: 'fmt_op', name: 'Fmt (Reflow Width)', type: 'transform', category: 'text', func: (input, fmtWidth) => fmt(input, fmtWidth), params: ['fmtWidth'] },
  { id: 'pr_op', name: 'Pr (Columns)', type: 'transform', category: 'text', func: (input, prColumns, prWidth, prSep) => pr(input, prColumns, prWidth, prSep), params: ['prColumns', 'prWidth', 'prSep'] },
  { id: 'tsort_op', name: 'Tsort (Topological Sort)', type: 'transform', category: 'text', func: tsort },
  { id: 'split_op', name: 'Split (Line Chunks)', type: 'transform', category: 'text', func: (input, splitLines, splitLabel) => splitChunks(input, splitLines, splitLabel), params: ['splitLines', 'splitLabel'] },
  { id: 'csplit_op', name: 'Csplit (Pattern Chunks)', type: 'transform', category: 'text', func: (input, csplitPattern, csplitLabel) => csplit(input, csplitPattern, csplitLabel), params: ['csplitPattern', 'csplitLabel'] },
  { id: 'od_op', name: 'Od (Octal/Hex Dump)', type: 'analysis', category: 'text', func: (input, odFormat) => od(input, odFormat || 'octal'), params: ['odFormat'] },
  { id: 'basename_op', name: 'Basename (Path)', type: 'transform', category: 'text', func: (input, pathSuffix) => basename(input, pathSuffix), params: ['pathSuffix'] },
  { id: 'dirname_op', name: 'Dirname (Path)', type: 'transform', category: 'text', func: dirname },
  { id: 'sort_uniq_op', name: 'Sort + Uniq', type: 'transform', category: 'text', func: (input, sortMode, reverse, delimiter) => sortUniq(input, { mode: sortMode || 'lexical', reverse, delimiter }), params: ['sortMode', 'reverse', 'delimiter'] },
  { id: 'numfmt_to_human', name: 'Numfmt (Humanize Bytes)', type: 'transform', category: 'text', func: (input, numfmtMode) => numfmtToHuman(input, numfmtMode || 'iec'), params: ['numfmtMode'] },
  { id: 'numfmt_from_human', name: 'Numfmt (Parse Human Bytes)', type: 'transform', category: 'text', func: (input, numfmtMode) => numfmtFromHuman(input, numfmtMode || 'iec'), params: ['numfmtMode'] },
  { id: 'factor_op', name: 'Factor (Prime Factors)', type: 'analysis', category: 'text', func: factor },

  // Utility / Analysis
  { id: 'swap_endianness', name: 'Swap Endianness', type: 'transform', category: 'utility', func: (input, wordSize) => swapEndianness(input, wordSize || 4), params: ['wordSize'] },
  { id: 'detect_file_type', name: 'Detect File Type', type: 'analysis', category: 'utility', func: detectFileType },
  // Universal "detect everything" analyzer (encodings, binary magic, crypto artifacts, hashes, IoC, entropy)
  // The identify engine (analysis/identify: calibrated cipher-type model, recursive layers, crypto structure) heads the report.
  { id: 'detect_input', name: 'Detect / Identify Input (Magic)', type: 'analysis', category: 'utility', func: async (input, inputFormat, verbose) => {
    const base = await detectInputReport(input, inputFormat || 'auto', verbose);
    let head = '';
    try { const m = await import('./analysis/identify/index.js'); head = (await m.identifyReportForOp(input, inputFormat || 'auto')) + '\n\n'; } catch { head = ''; }
    return head + base;
  }, params: ['inputFormat', 'verbose'] },
  { id: 'crypto_detect', name: 'Detect Crypto Artifact', type: 'analysis', category: 'utility', func: (input, inputFormat, verbose) => cryptoDetectReport(input, inputFormat || 'auto', verbose), params: ['inputFormat', 'verbose'] },
  // Automatic cryptanalysis (quipqiup-style auto-solvers, English n-gram fitness)
  { id: 'detect_cipher_type', name: 'Cryptogram / Cipher Detector', type: 'analysis', category: 'cryptanalysis', func: opDetectCipherType },
  { id: 'solve_substitution', name: 'Solve Substitution (Auto)', type: 'analysis', category: 'cryptanalysis', func: (input, saRestarts, saIterations) => opSolveSubstitution(input, saRestarts, saIterations), params: ['saRestarts', 'saIterations'] },
  { id: 'caesar_bruteforce', name: 'Caesar / ROT Brute Force', type: 'analysis', category: 'cryptanalysis', func: opCaesarBruteForce },
  { id: 'solve_vigenere', name: 'Solve Vigenere (Auto)', type: 'analysis', category: 'cryptanalysis', func: (input, vigMaxKeyLen) => opSolveVigenere(input, vigMaxKeyLen), params: ['vigMaxKeyLen'] },
  { id: 'auto_solve_cipher', name: 'Auto Solve Cipher', type: 'analysis', category: 'cryptanalysis', func: (input, saRestarts) => opAutoSolve(input, saRestarts), params: ['saRestarts'] },
  // Advanced cryptanalysis: homophonic solver, transposition tools, Kryptos presets
  { id: 'solve_homophonic', name: 'Solve Homophonic Substitution (Zodiac class)', type: 'analysis', category: 'cryptanalysis', func: (input, hcRestarts, hcIterations) => opSolveHomophonic(input, hcRestarts, hcIterations), params: ['hcRestarts', 'hcIterations'] },
  { id: 'detect_transposition_period', name: 'Transposition / Period Detector', type: 'analysis', category: 'cryptanalysis', func: (input, ntMaxPeriod) => opDetectTranspositionPeriod(input, ntMaxPeriod), params: ['ntMaxPeriod'] },
  { id: 'untranspose_grid', name: 'Untranspose Grid (read order)', type: 'analysis', category: 'cryptanalysis', func: (input, rows, cols, readOrder, gridRowStep, gridColStep) => opUntransposeGrid(input, rows, cols, readOrder || 'columns', gridRowStep, gridColStep), params: ['rows', 'cols', 'readOrder', 'gridRowStep', 'gridColStep'] },
  { id: 'transpose_grid', name: 'Transpose Grid (read order)', type: 'cipher', category: 'cryptanalysis', func: (input, rows, cols, readOrder, gridRowStep, gridColStep) => opTransposeGrid(input, rows, cols, readOrder || 'columns', gridRowStep, gridColStep), params: ['rows', 'cols', 'readOrder', 'gridRowStep', 'gridColStep'] },
  { id: 'keyed_vigenere_kryptos_encrypt', name: 'Keyed-Alphabet Vigenere (Kryptos) Encrypt', type: 'cipher', category: 'cryptanalysis', func: (input, kvKey, kvAlphabet) => keyedVigenereKryptosEncrypt(input, kvKey || 'PALIMPSEST', kvAlphabet || 'KRYPTOS'), params: ['kvKey', 'kvAlphabet'] },
  { id: 'keyed_vigenere_kryptos_decrypt', name: 'Keyed-Alphabet Vigenere (Kryptos) Decrypt', type: 'cipher', category: 'cryptanalysis', func: (input, kvKey, kvAlphabet) => keyedVigenereKryptosDecrypt(input, kvKey || 'PALIMPSEST', kvAlphabet || 'KRYPTOS'), params: ['kvKey', 'kvAlphabet'] },
  { id: 'kryptos_k1', name: 'Kryptos K1 (solve preset)', type: 'analysis', category: 'cryptanalysis', func: opKryptosK1 },
  { id: 'kryptos_k2', name: 'Kryptos K2 (decrypt with ABSCISSA)', type: 'analysis', category: 'cryptanalysis', func: opKryptosK2 },
  // Generic substitution primitives (keyed monoalphabetic + arbitrary char table)
  { id: 'substitution_encode', name: 'Monoalphabetic Substitution (keyed)', type: 'cipher', category: 'cipher', func: (input, keyAlphabet) => substitutionEncode(input, keyAlphabet || 'QWERTYUIOPASDFGHJKLZXCVBNM'), params: ['keyAlphabet'] },
  { id: 'substitution_decode', name: 'Monoalphabetic Substitution Decode (keyed)', type: 'cipher', category: 'cipher', func: (input, keyAlphabet) => substitutionDecode(input, keyAlphabet || 'QWERTYUIOPASDFGHJKLZXCVBNM'), params: ['keyAlphabet'] },
  { id: 'char_substitute', name: 'Character Substitution (map)', type: 'cipher', category: 'cipher', func: (input, from, to) => charSubstituteEncode(input, from, to), params: ['from', 'to'] },
  { id: 'char_substitute_inverse', name: 'Character Substitution Decode (map)', type: 'cipher', category: 'cipher', func: (input, from, to) => charSubstituteInverse(input, from, to), params: ['from', 'to'] },
  { id: 'luhn_check', name: 'Luhn Checksum', type: 'analysis', category: 'checksum', func: luhnCheck },
  { id: 'adler32', name: 'Adler-32', type: 'hash', category: 'checksum', func: adler32 },
  { id: 'fletcher16', name: 'Fletcher-16', type: 'hash', category: 'checksum', func: fletcher16 },
  { id: 'hamming_distance', name: 'Hamming Distance', type: 'analysis', category: 'utility', func: hammingDistance, params: ['compare'] },
  { id: 'frequency_analysis', name: 'Frequency Analysis', type: 'analysis', category: 'utility', func: frequencyAnalysis },
  { id: 'entropy', name: 'Entropy', type: 'analysis', category: 'utility', func: calculateEntropy },

  // Shellcode operations
  { id: 'shellcode_format', name: 'Shellcode Format Convert', type: 'transform', category: 'shellcode', func: (input, format) => shellcodeToFormat(input, format || 'c_array'), params: ['format'] },
  { id: 'shellcode_bad_chars', name: 'Shellcode Bad Chars', type: 'analysis', category: 'shellcode', func: (input, badChars) => shellcodeBadChars(input, badChars || '\\x00\\x0a\\x0d'), params: ['badChars'] },
  { id: 'shellcode_xor_encode', name: 'Shellcode XOR Encode', type: 'transform', category: 'shellcode', func: (input, key, avoidChars) => shellcodeXorEncode(input, key || '0x41', avoidChars), params: ['key', 'avoidChars'] },
  { id: 'shellcode_nop_sled', name: 'NOP Sled Generator', type: 'generator', category: 'shellcode', func: (input, length, arch, variant) => generateNopSled(input, length, arch || 'x86', variant || 'standard'), params: ['length', 'arch', 'variant'] },
  { id: 'shellcode_analyze', name: 'Shellcode Analyze', type: 'analysis', category: 'shellcode', func: shellcodeAnalyze },
  { id: 'shellcode_alphanum', name: 'Shellcode Alphanumeric Encode', type: 'transform', category: 'shellcode', func: shellcodeAlphanumEncode },
  { id: 'shellcode_strings', name: 'Shellcode Extract Strings', type: 'extraction', category: 'shellcode', func: (input, minLength) => shellcodeStrings(input, minLength || 4), params: ['minLength'] },
  { id: 'shellcode_pattern', name: 'MSF Pattern Create', type: 'generator', category: 'shellcode', func: (input, length) => shellcodePattern(input, orD(length, 500)), params: ['length'] },
  { id: 'shellcode_pattern_offset', name: 'MSF Pattern Offset', type: 'analysis', category: 'shellcode', func: shellcodePatternOffset, params: ['search'] },

  // Web Pentester tools
  { id: 'xss_encode', name: 'XSS Payload Encode', type: 'transform', category: 'security', func: (input, variant) => xssPayloadEncode(input, variant || 'all'), params: ['variant'] },
  { id: 'sqli_encode', name: 'SQLi Payload Encode', type: 'transform', category: 'security', func: (input, variant) => sqliPayloadEncode(input, variant || 'all'), params: ['variant'] },
  { id: 'cmdi_encode', name: 'Command Injection Encode', type: 'transform', category: 'security', func: (input, variant) => cmdInjectionEncode(input, variant || 'all'), params: ['variant'] },
  { id: 'parse_http_headers', name: 'Parse HTTP Headers', type: 'analysis', category: 'security', func: parseHttpHeaders },
  { id: 'parse_cookies', name: 'Parse Cookies', type: 'analysis', category: 'security', func: parseCookies },
  { id: 'cookie_decode', name: 'Cookie Decode / Parse', type: 'decode', category: 'security', func: cookieDecode },
  { id: 'cookie_encode', name: 'Cookie Encode / Build', type: 'encode', category: 'security', func: cookieEncode, params: ['cookiePath', 'cookieDomain', 'secure', 'httpOnly', 'sameSite', 'maxAge', 'expires', 'urlEncodeValue', 'cookieFormat'] },
  { id: 'parse_url', name: 'Parse URL', type: 'analysis', category: 'security', func: parseUrl },
  { id: 'ssrf_payloads', name: 'SSRF Payload Generator', type: 'generator', category: 'security', func: ssrfPayloadGenerate },
  { id: 'reverse_shell', name: 'Reverse Shell Generator', type: 'generator', category: 'security', func: (input, port) => reverseShellGenerate(input, String(port ?? '').trim() === '' ? '4444' : /^\d+$/.test(String(port).trim()) ? String(minIntOrD(port, 4444, 'Port')) : String(port)), params: ['port'] },
  { id: 'csrf_token', name: 'Generate CSRF Token', type: 'generator', category: 'security', func: (input, format, length) => generateCsrfToken(input, format || 'hex', length || 32), params: ['format', 'length'] },
  { id: 'http_basic_auth_encode', name: 'HTTP Basic Auth Encode', type: 'encode', category: 'security', func: (input, password) => httpBasicAuthEncode(input, password || ''), params: ['password'] },
  { id: 'http_basic_auth_decode', name: 'HTTP Basic Auth Decode', type: 'decode', category: 'security', func: httpBasicAuthDecode },

  // XML/JSON Pentesting
  { id: 'xxe_payloads', name: 'XXE Payload Generator', type: 'generator', category: 'security', func: (input, variant) => xxePayloadGenerate(input, variant || 'all'), params: ['variant'] },
  { id: 'xpath_inject', name: 'XPath Injection Encode', type: 'transform', category: 'security', func: (input, variant) => xpathInjectionEncode(input, variant || 'all'), params: ['variant'] },
  { id: 'xml_cdata_wrap', name: 'XML CDATA Wrap', type: 'transform', category: 'security', func: xmlCdataWrap },
  { id: 'soap_envelope', name: 'SOAP Envelope Wrap', type: 'transform', category: 'security', func: soapEnvelopeWrap, params: ['action', 'namespace'] },
  { id: 'xml_bomb', name: 'XML Bomb (Billion Laughs)', type: 'generator', category: 'security', func: (input, depth) => xmlBombGenerate(input, String(minIntOrD(depth, 9, 'Depth'))), params: ['depth'] },
  { id: 'svg_xss', name: 'SVG XSS Generator', type: 'generator', category: 'security', func: (input, variant) => svgXssGenerate(input, variant || 'all'), params: ['variant'] },
  { id: 'xml_entity_encode', name: 'XML Entity Encode (WAF Bypass)', type: 'transform', category: 'security', func: (input, variant) => xmlEntityEncode(input, variant || 'all'), params: ['variant'] },
  { id: 'ssti_payloads', name: 'SSTI Payload Encode', type: 'generator', category: 'security', func: (input, engine) => sstiPayloadEncode(input, engine || 'all'), params: ['engine'] },
  { id: 'json_path_extract', name: 'JSON Path Extract', type: 'transform', category: 'dataformat', func: jsonPathExtract, params: ['path'] },
  { id: 'json_flatten', name: 'JSON Flatten', type: 'transform', category: 'dataformat', func: jsonFlatten, params: ['delimiter'] },
  { id: 'json_unflatten', name: 'JSON Unflatten', type: 'transform', category: 'dataformat', func: jsonUnflatten, params: ['delimiter'] },

  // Query / Extract (JSONPath, JSONata/jq, XPath, CSS)
  { id: 'jsonpath_query', name: 'JSONPath Expression', type: 'transform', category: 'query', func: jsonpathQuery, params: ['jsonPath'] },
  { id: 'jq_query', name: 'JSONata / jq-style Query', type: 'transform', category: 'query', func: jqQuery, params: ['jqExpr'] },
  { id: 'xpath_query', name: 'XPath Expression', type: 'transform', category: 'query', func: xpathQuery, params: ['xpath'] },
  { id: 'css_select', name: 'CSS Selector Extract', type: 'transform', category: 'query', func: cssSelect, params: ['cssSelector', 'cssExtract'] },
  { id: 'json_keys', name: 'JSON Keys', type: 'transform', category: 'query', func: jsonKeys },
  { id: 'json_values', name: 'JSON Values', type: 'transform', category: 'query', func: jsonValues },

  { id: 'json_to_querystring', name: 'JSON to Query String', type: 'transform', category: 'dataformat', func: jsonToQueryString },
  { id: 'querystring_to_json', name: 'Query String to JSON', type: 'transform', category: 'dataformat', func: queryStringToJson },
  { id: 'jsonp_wrap', name: 'JSONP Callback Wrap', type: 'transform', category: 'dataformat', func: jsonpCallbackWrap, params: ['callback'] },
  { id: 'prototype_pollution', name: 'Prototype Pollution Payloads', type: 'generator', category: 'security', func: prototypePollutionPayloads },

  // GraphQL Pentesting
  { id: 'graphql_introspection', name: 'GraphQL Introspection Query', type: 'generator', category: 'security', func: graphqlIntrospection },
  { id: 'graphql_type_probe', name: 'GraphQL Type Probe', type: 'generator', category: 'security', func: graphqlTypeProbe },
  { id: 'graphql_field_suggest', name: 'GraphQL Field Suggestion', type: 'generator', category: 'security', func: graphqlFieldSuggestion },
  { id: 'graphql_injection', name: 'GraphQL Injection Payloads', type: 'generator', category: 'security', func: graphqlInjectionPayloads },
  { id: 'graphql_bypasses', name: 'GraphQL WAF Bypass', type: 'generator', category: 'security', func: graphqlBypasses },

  // SHA3 family
  { id: 'sha3_224', name: 'SHA3-224', type: 'hash', category: 'hash', func: hashSha3_224 },
  { id: 'sha3_256', name: 'SHA3-256', type: 'hash', category: 'hash', func: hashSha3_256 },
  { id: 'sha3_384', name: 'SHA3-384', type: 'hash', category: 'hash', func: hashSha3_384 },
  { id: 'sha3_512', name: 'SHA3-512', type: 'hash', category: 'hash', func: hashSha3_512 },

  // Keccak
  { id: 'keccak_224', name: 'Keccak-224', type: 'hash', category: 'hash', func: hashKeccak224 },
  { id: 'keccak_256', name: 'Keccak-256', type: 'hash', category: 'hash', func: hashKeccak256 },
  { id: 'keccak_384', name: 'Keccak-384', type: 'hash', category: 'hash', func: hashKeccak384 },
  { id: 'keccak_512', name: 'Keccak-512', type: 'hash', category: 'hash', func: hashKeccak512 },

  // BLAKE2 / BLAKE3
  { id: 'blake2b', name: 'BLAKE2b', type: 'hash', category: 'hash', func: (input, outputLength) => hashBlake2b(input, minIntOrD(outputLength, 64, 'Output length')), params: ['outputLength'] },
  { id: 'blake2s', name: 'BLAKE2s', type: 'hash', category: 'hash', func: (input, outputLength) => hashBlake2s(input, minIntOrD(outputLength, 32, 'Output length')), params: ['outputLength'] },
  { id: 'blake3', name: 'BLAKE3', type: 'hash', category: 'hash', func: (input, outputLength) => hashBlake3(input, minIntOrD(outputLength, 32, 'Output length')), params: ['outputLength'] },
  { id: 'blake2b_keyed', name: 'BLAKE2b Keyed (MAC)', type: 'hash', category: 'hash', func: blake2bKeyed, params: ['blakeKey', 'blakeKeyFormat', 'blake2bOutLen'] },
  { id: 'blake2s_keyed', name: 'BLAKE2s Keyed (MAC)', type: 'hash', category: 'hash', func: blake2sKeyed, params: ['blakeKey', 'blakeKeyFormat', 'blake2sOutLen'] },
  { id: 'blake3_keyed', name: 'BLAKE3 Keyed Hash', type: 'hash', category: 'hash', func: blake3Keyed, params: ['blakeKey', 'blakeKeyFormat', 'blake3OutLen'] },
  { id: 'blake3_derive_key', name: 'BLAKE3 Derive Key', type: 'hash', category: 'hash', func: blake3DeriveKey, params: ['blake3Context', 'blake3OutLen'] },

  // RIPEMD-160
  { id: 'ripemd160', name: 'RIPEMD-160', type: 'hash', category: 'hash', func: hashRipemd160 },

  // Additional SHA-2 and other digests
  { id: 'sha224', name: 'SHA-224', type: 'hash', category: 'hash', func: hashSha224 },
  { id: 'sha512_224', name: 'SHA-512/224', type: 'hash', category: 'hash', func: hashSha512_224 },
  { id: 'sha512_256', name: 'SHA-512/256', type: 'hash', category: 'hash', func: hashSha512_256 },
  { id: 'sm3', name: 'SM3', type: 'hash', category: 'hash', func: hashSm3 },
  { id: 'xxh32', name: 'xxHash (XXH32)', type: 'hash', category: 'checksum', func: (input, seed) => xxh32(input, parseInt(seed) || 0), params: ['seed'] },
  { id: 'xxh64', name: 'xxHash (XXH64)', type: 'hash', category: 'checksum', func: (input, seed) => xxh64(input, parseInt(seed) || 0), params: ['seed'] },
  { id: 'murmur3_x86_32', name: 'MurmurHash3 (x86, 32-bit)', type: 'hash', category: 'checksum', func: (input, seed) => murmur3_x86_32(input, parseInt(seed) || 0), params: ['seed'] },

  // Salsa20 / XSalsa20
  { id: 'salsa20_encrypt', name: 'Salsa20 Encrypt', type: 'cipher', category: 'cipher', func: salsa20Encrypt, params: ['key', 'nonce', 'keyFormat', 'nonceFormat'] },
  { id: 'salsa20_decrypt', name: 'Salsa20 Decrypt', type: 'cipher', category: 'cipher', func: salsa20Decrypt, params: ['key', 'nonce', 'keyFormat', 'nonceFormat'] },
  { id: 'xsalsa20_encrypt', name: 'XSalsa20 Encrypt', type: 'cipher', category: 'cipher', func: xsalsa20Encrypt, params: ['key', 'nonce', 'keyFormat', 'nonceFormat'] },
  { id: 'xsalsa20_decrypt', name: 'XSalsa20 Decrypt', type: 'cipher', category: 'cipher', func: xsalsa20Decrypt, params: ['key', 'nonce', 'keyFormat', 'nonceFormat'] },

  // Datetime operations
  { id: 'from_unix_timestamp', name: 'From Unix Timestamp', type: 'transform', category: 'datetime', func: (input, unit) => { const r = fromUnixTimestamp(input.trim(), unit || 'seconds'); return typeof r === 'object' ? JSON.stringify(r, null, 2) : String(r); }, params: ['unit'] },
  { id: 'to_unix_timestamp', name: 'To Unix Timestamp', type: 'transform', category: 'datetime', func: (input, unit) => { const r = toUnixTimestamp(input.trim(), unit || 'seconds'); return typeof r === 'object' ? JSON.stringify(r, null, 2) : String(r); }, params: ['unit'] },
  { id: 'from_windows_filetime', name: 'From Windows FILETIME', type: 'transform', category: 'datetime', func: (input) => { const r = fromWindowsFiletime(input.trim()); return typeof r === 'object' ? JSON.stringify(r, null, 2) : String(r); } },
  { id: 'to_windows_filetime', name: 'To Windows FILETIME', type: 'transform', category: 'datetime', func: (input) => { const r = toWindowsFiletime(input.trim()); return typeof r === 'object' ? JSON.stringify(r, null, 2) : String(r); } },
  { id: 'parse_datetime', name: 'Parse Date/Time', type: 'analysis', category: 'datetime', func: (input) => { const r = parseDateFormats(input.trim()); return typeof r === 'object' ? JSON.stringify(r, null, 2) : String(r); } },
  { id: 'calculate_duration', name: 'Calculate Duration', type: 'analysis', category: 'datetime', func: (input, endDate) => { const r = calculateDuration(input.trim(), endDate || new Date().toISOString()); return typeof r === 'object' ? JSON.stringify(r, null, 2) : String(r); }, params: ['endDate'] },
  { id: 'generate_timestamps', name: 'Generate Timestamps', type: 'generator', category: 'datetime', func: (input) => { const r = generateTimestamps(input.trim() || new Date().toISOString()); return typeof r === 'object' ? JSON.stringify(r, null, 2) : String(r); } },

  // Phishing assessment
  { id: 'domain_fuzz', name: 'Domain Permutation Fuzzer', type: 'generator', category: 'security', func: (input, methods) => domainFuzz(input, methods || 'all'), params: ['methods'] },
  { id: 'homoglyph_domain', name: 'Homoglyph Domain Generator', type: 'generator', category: 'security', func: homoglyphDomain },
  { id: 'parse_email_headers', name: 'Parse Email Headers', type: 'analysis', category: 'security', func: parseEmailHeaders },

  // Deserialization + injection payloads / analyzers
  { id: 'java_serialized_marker', name: 'Java Serialized Object (marker)', type: 'generator', category: 'security', func: javaSerializedMarker },
  { id: 'python_pickle_payload', name: 'Python Pickle (opcode)', type: 'generator', category: 'security', func: (input, cmd) => pythonPicklePayload(input, cmd), params: ['cmd'] },
  { id: 'php_serialized', name: 'PHP Serialized Object', type: 'transform', category: 'security', func: phpSerialized },
  { id: 'php_unserialize_parse', name: 'PHP Unserialize Parse', type: 'analysis', category: 'security', func: phpUnserializeParse },
  { id: 'jndi_log4shell', name: 'JNDI / Log4Shell string', type: 'generator', category: 'security', func: (input, host, path, scheme) => jndiLog4shell(input, host, path, scheme || 'ldap'), params: ['host', 'path', 'scheme'] },
  { id: 'ldap_injection_encode', name: 'LDAP Injection', type: 'transform', category: 'security', func: (input, variant) => ldapInjectionEncode(input, variant || 'all'), params: ['variant'] },
  { id: 'nosql_injection', name: 'NoSQL (Mongo) Injection', type: 'generator', category: 'security', func: (input, field, variant) => nosqlInjection(input, field, variant || 'all'), params: ['field', 'variant'] },
  { id: 'xinclude_payload', name: 'XInclude', type: 'generator', category: 'security', func: (input, host, path) => xincludePayload(input, host, path), params: ['host', 'path'] },
  { id: 'csp_analyzer', name: 'CSP Analyzer', type: 'analysis', category: 'security', func: cspAnalyzer },
  { id: 'cors_analyzer', name: 'CORS Analyzer', type: 'analysis', category: 'security', func: corsAnalyzer },

  // Crypto attack / misuse toolkit
  { id: 'hash_length_extension', name: 'Hash Length-Extension', type: 'crypto', category: 'crypto_attacks', func: (input, knownHash, originalLength, appendData, hashAlgo, appendFormat) => hashLengthExtension(input, knownHash, originalLength, appendData, hashAlgo || 'sha256', appendFormat || 'text'), params: ['knownHash', 'originalLength', 'appendData', 'hashAlgo', 'appendFormat'] },
  { id: 'ecb_detect', name: 'ECB Mode Detector', type: 'analysis', category: 'crypto_attacks', func: (input, ecbBlockSize) => ecbDetect(input, ecbBlockSize || 16), params: ['ecbBlockSize'] },
  { id: 'cbc_bitflip', name: 'CBC Bit-Flip Calculator', type: 'crypto', category: 'crypto_attacks', func: (input, desiredText, priorBlock, bitflipFormat) => cbcBitflip(input, desiredText, priorBlock, bitflipFormat || 'text'), params: ['desiredText', 'priorBlock', 'bitflipFormat'] },
  { id: 'padding_oracle_sim', name: 'CBC Padding-Oracle (simulated)', type: 'crypto', category: 'crypto_attacks', func: (input, oracleKey, oracleKeyFormat) => paddingOracleSim(input, oracleKey, oracleKeyFormat), params: ['oracleKey', 'oracleKeyFormat'] },
  { id: 'rsa_attacks', name: 'RSA Attack Suite', type: 'crypto', category: 'crypto_attacks', func: (input, rsaMode, rsaN, rsaE, rsaC, rsaE1, rsaE2, rsaC1, rsaC2, rsaModuli, rsaCts, rsaBound) => { [rsaN, rsaE] = keyToNE(rsaN, rsaE); return rsaAttacks(input, rsaMode || 'fermat', rsaN, rsaE, rsaC, rsaE1, rsaE2, rsaC1, rsaC2, rsaModuli, rsaCts, rsaBound); }, params: ['rsaMode', 'rsaN', 'rsaE', 'rsaC', 'rsaE1', 'rsaE2', 'rsaC1', 'rsaC2', 'rsaModuli', 'rsaCts', 'rsaBound'] },
  { id: 'ecdsa_nonce_reuse', name: 'ECDSA Nonce-Reuse Recovery', type: 'crypto', category: 'crypto_attacks', func: (input, ecdsaR, ecdsaS1, ecdsaS2, ecdsaH1, ecdsaH2, ecdsaCurve) => ecdsaNonceReuse(input, ecdsaR, ecdsaS1, ecdsaS2, ecdsaH1, ecdsaH2, ecdsaCurve || 'P-256'), params: ['ecdsaR', 'ecdsaS1', 'ecdsaS2', 'ecdsaH1', 'ecdsaH2', 'ecdsaCurve'] },
  { id: 'xor_cribdrag', name: 'XOR Crib-Drag / Two-Time Pad', type: 'analysis', category: 'crypto_attacks', func: (input, cribText, secondCiphertext, xorFormat) => xorCribDrag(input, cribText, secondCiphertext, xorFormat || 'hex'), params: ['cribText', 'secondCiphertext', 'xorFormat'] },
  { id: 'xor_keysearch', name: 'XOR Key Search', type: 'analysis', category: 'crypto_attacks', func: (input, xorFormat, xorMaxKeyLen, xorCrib, xorCribFormat, xorCribOffset) => xorKeySearch(input, xorFormat || 'hex', xorMaxKeyLen || 40, xorCrib || '', xorCribFormat || 'text', xorCribOffset ?? ''), params: ['xorFormat', 'xorMaxKeyLen', 'xorCrib', 'xorCribFormat', 'xorCribOffset'] },

  // Media steganography (image + audio). Carrier travels as a text container
  // ("SIMG1:"/"SWAV1:"); the MediaSteganography component bridges real uploads.
  { id: 'steg_embed', name: 'Hide Data in Image', type: 'steganography', category: 'steganography', func: (input, stegMessage, stegTechnique, stegPassword) => stegEmbedImage(input, stegMessage, stegTechnique || 'lsb', stegPassword), params: ['stegMessage', 'stegTechnique', 'stegPassword'] },
  { id: 'steg_extract', name: 'Extract Data from Image', type: 'steganography', category: 'steganography', func: (input, stegTechnique, stegPassword, stegOriginal) => stegExtractImage(input, stegTechnique || 'lsb', stegPassword, stegOriginal), params: ['stegTechnique', 'stegPassword', 'stegOriginal'] },
  { id: 'steg_analyze_capacity', name: 'Analyze Image Steganography Capacity', type: 'steganography', category: 'steganography', func: (input, stegTechnique) => stegAnalyzeCapacity(input, stegTechnique || 'lsb'), params: ['stegTechnique'] },
  { id: 'steg_audio_embed', name: 'Hide Data in Audio (WAV)', type: 'steganography', category: 'steganography', func: (input, stegMessage) => stegEmbedAudio(input, stegMessage), params: ['stegMessage'] },
  { id: 'steg_audio_extract', name: 'Extract Data from Audio (WAV)', type: 'steganography', category: 'steganography', func: (input) => stegExtractAudio(input) },
  { id: 'steg_file_embed', name: 'Hide Data in Any File (appended-data)', type: 'steganography', category: 'steganography', func: (input, stegMessage) => stegFileEmbed(input, stegMessage), params: ['stegMessage'] },
  { id: 'steg_file_extract', name: 'Extract Data from Any File (appended-data)', type: 'steganography', category: 'steganography', func: (input) => stegFileExtract(input) },

  // Stego format-anomaly / enhancement / audio-decode tooling (stegFormats.js).
  // Carriers: real file bytes as hex/base64 (or an "SWAV1:" WAV carrier) for the
  // inspectors/decoders; "SIMG1:" raw-RGBA carriers for the pixel filters. All
  // return strings (reports, a viewable "SIMG1:" carrier, or a PNG data-URL).
  { id: 'chunk_inspect', name: 'PNG / JPEG / GIF Chunk Inspector', type: 'analysis', category: 'stego_tools', func: (input, bytesFormat) => chunkInspect(input, bytesFormat || 'auto'), params: ['bytesFormat'] },
  { id: 'png_fix_dimensions', name: 'PNG Dimension Recovery (IHDR CRC brute)', type: 'analysis', category: 'stego_tools', func: (input, bytesFormat, pngMaxDim) => pngFixDimensions(input, bytesFormat || 'auto', pngMaxDim), params: ['bytesFormat', 'pngMaxDim'] },
  { id: 'riff_wav_inspect', name: 'RIFF / WAV Chunk Inspector', type: 'analysis', category: 'stego_tools', func: (input, bytesFormat) => riffWavInspect(input, bytesFormat || 'auto'), params: ['bytesFormat'] },
  { id: 'image_enhance', name: 'Image Enhancement Filters', type: 'transform', category: 'stego_tools', func: (input, enhance, enhanceAmount) => imageEnhance(input, enhance || 'highpass', enhanceAmount), params: ['enhance', 'enhanceAmount'] },
  { id: 'ela', name: 'Error Level Analysis', type: 'analysis', category: 'stego_tools', func: (input, elaQuality, elaScale) => errorLevelAnalysis(input, elaQuality, elaScale), params: ['elaQuality', 'elaScale'] },
  { id: 'whitespace_stego_encode', name: 'Whitespace / SNOW Encode', type: 'transform', category: 'stego_tools', func: (input, wsCover) => whitespaceStegoEncode(input, wsCover || ''), params: ['wsCover'] },
  { id: 'whitespace_stego_decode', name: 'Whitespace / SNOW Decode', type: 'analysis', category: 'stego_tools', func: (input) => whitespaceStegoDecode(input) },
  { id: 'dtmf_decode', name: 'DTMF Decode', type: 'analysis', category: 'stego_tools', func: (input, bytesFormat) => dtmfDecode(input, bytesFormat || 'auto'), params: ['bytesFormat'] },
  { id: 'morse_audio_decode', name: 'Audio Morse Decode', type: 'analysis', category: 'stego_tools', func: (input, bytesFormat) => morseAudioDecode(input, bytesFormat || 'auto'), params: ['bytesFormat'] },

  // StegSolve / zsteg-style image filter suite (stego_tools category).
  { id: 'plane_filter', name: 'Bit-Plane Filter', type: 'transform', category: 'stego_tools', func: (input, planeChannel, planeIndex, stegImgFmt) => planeFilter(input, planeChannel || 'r', planeIndex, stegImgFmt || 'png'), params: ['planeChannel', 'planeIndex', 'stegImgFmt'] },
  { id: 'plane_browser', name: 'Bit-Plane Browser', type: 'transform', category: 'stego_tools', func: (input, planeChannel, stegImgFmt) => planeBrowser(input, planeChannel || 'r', stegImgFmt || 'png'), params: ['planeChannel', 'stegImgFmt'] },
  { id: 'color_filters', name: 'Color Filter', type: 'transform', category: 'stego_tools', func: (input, colorFilter, colorSeed, colorThreshold, stegImgFmt) => colorFilters(input, colorFilter || 'invert', colorSeed, colorThreshold, stegImgFmt || 'png'), params: ['colorFilter', 'colorSeed', 'colorThreshold', 'stegImgFmt'] },
  { id: 'xor_mask', name: 'XOR Mask', type: 'transform', category: 'stego_tools', func: (input, xorMaskByte, stegImgFmt) => xorMask(input, xorMaskByte, stegImgFmt || 'png'), params: ['xorMaskByte', 'stegImgFmt'] },
  { id: 'and_mask', name: 'AND Mask', type: 'transform', category: 'stego_tools', func: (input, andMaskByte, stegImgFmt) => andMask(input, andMaskByte, stegImgFmt || 'png'), params: ['andMaskByte', 'stegImgFmt'] },
  { id: 'image_combine', name: 'Combine Two Images', type: 'transform', category: 'stego_tools', func: (input, imageB, combineOp, stegImgFmt) => imageCombine(input, imageB, combineOp || 'xor', stegImgFmt || 'png'), params: ['imageB', 'combineOp', 'stegImgFmt'] },
  { id: 'lsb_extract_ordered', name: 'Extract LSB (ordered)', type: 'analysis', category: 'stego_tools', func: (input, lsbBitOrder, lsbChannelOrder, lsbBit, lsbScan) => lsbExtractOrdered(input, lsbBitOrder || 'b1', lsbChannelOrder || 'r', lsbBit || 'msb', lsbScan || 'xy'), params: ['lsbBitOrder', 'lsbChannelOrder', 'lsbBit', 'lsbScan'] },
  { id: 'zsteg_brute', name: 'LSB Brute Extract (zsteg-style)', type: 'analysis', category: 'stego_tools', func: (input, zstegMinRun) => zstegBrute(input, zstegMinRun), params: ['zstegMinRun'] },

  // ==== Steganalysis: SEE + DETECT hidden data (steganography/steganalysis.js) ====
  // Spectrogram + 2D frequency view make hidden images visible; chi-square / RS /
  // SPA / ensemble detect LSB payloads. Images arrive as "SIMG1:" carriers, audio
  // as "SWAV1:" carriers (or WAV base64/hex). All return STRING and never throw.
  { id: 'audio_spectrogram', name: 'Audio Spectrogram', type: 'analysis', category: 'steganalysis', func: (input, fftSize, overlap, saColormap, logScale, saOutput) => audioSpectrogram(input, fftSize || 1024, overlap, saColormap || 'grayscale', logScale, saOutput || 'carrier'), params: ['fftSize', 'overlap', 'saColormap', 'logScale', 'saOutput'] },
  { id: 'image_dft', name: 'Image 2D Frequency View (DFT)', type: 'analysis', category: 'steganalysis', func: (input, saColormap, logScale, saOutput) => imageDFT(input, saColormap || 'grayscale', logScale, saOutput || 'carrier'), params: ['saColormap', 'logScale', 'saOutput'] },
  { id: 'chi_square_attack', name: 'Chi-Square LSB Attack', type: 'analysis', category: 'steganalysis', func: (input) => chiSquareAttack(input) },
  { id: 'rs_analysis', name: 'RS Analysis', type: 'analysis', category: 'steganalysis', func: (input) => rsAnalysis(input) },
  { id: 'sample_pair', name: 'Sample Pair Analysis', type: 'analysis', category: 'steganalysis', func: (input) => samplePairAnalysis(input) },
  { id: 'stego_detect', name: 'Stego Detector (ensemble)', type: 'analysis', category: 'steganalysis', func: (input) => stegoDetect(input) },
  { id: 'audio_lsb_chi', name: 'Audio LSB Chi-Square', type: 'analysis', category: 'steganalysis', func: (input) => audioLSBChi(input) },
  { id: 'color_histogram', name: 'Color / Value Histogram', type: 'analysis', category: 'steganalysis', func: (input, saOutput) => colorHistogram(input, saOutput || 'csv'), params: ['saOutput'] },

  // ==== Networking parsers + TLS/SSH fingerprints (netparse.js) ====
  { id: 'ipv4_parse', name: 'Parse IPv4', type: 'analysis', category: 'networking', func: npParseIPv4 },
  { id: 'ipv6_parse', name: 'Parse IPv6', type: 'analysis', category: 'networking', func: npParseIPv6 },
  { id: 'ip_cidr_parse', name: 'Parse IP Range / CIDR', type: 'analysis', category: 'networking', func: (input, ipRangeOutput, ipExpandLimit) => npParseIpRangeCidr(input, ipRangeOutput || 'summary', ipExpandLimit), params: ['ipRangeOutput', 'ipExpandLimit'] },
  { id: 'change_ip_format', name: 'Change IP Format', type: 'transform', category: 'networking', func: (input, ipOutputFormat, ipInputFormat) => npChangeIpFormat(input, ipOutputFormat || 'integer', ipInputFormat || 'auto'), params: ['ipOutputFormat', 'ipInputFormat'] },
  { id: 'group_ips', name: 'Group IP Addresses', type: 'analysis', category: 'networking', func: (input, groupPrefix) => npGroupIps(input, groupPrefix), params: ['groupPrefix'] },
  { id: 'parse_uri', name: 'Parse URI', type: 'analysis', category: 'networking', func: npParseUri },
  { id: 'parse_ethernet', name: 'Parse Ethernet Header', type: 'analysis', category: 'networking', func: npParseEthernet },
  { id: 'parse_ipv4_packet', name: 'Parse IPv4 Packet Header', type: 'analysis', category: 'networking', func: npParseIPv4Packet },
  { id: 'parse_tcp', name: 'Parse TCP Header', type: 'analysis', category: 'networking', func: npParseTcp },
  { id: 'parse_udp', name: 'Parse UDP Header', type: 'analysis', category: 'networking', func: npParseUdp },
  { id: 'ja3', name: 'JA3 Fingerprint', type: 'analysis', category: 'networking', func: npJa3 },
  { id: 'ja3s', name: 'JA3S Fingerprint', type: 'analysis', category: 'networking', func: npJa3s },
  { id: 'ja4', name: 'JA4 Fingerprint', type: 'analysis', category: 'networking', func: npJa4 },
  { id: 'ja4s', name: 'JA4S Fingerprint', type: 'analysis', category: 'networking', func: npJa4s },
  { id: 'hassh', name: 'HASSH Fingerprint (SSH client)', type: 'analysis', category: 'networking', func: npHassh },
  { id: 'hassh_server', name: 'HASSHServer Fingerprint (SSH server)', type: 'analysis', category: 'networking', func: npHasshServer },

  // ==== Forensics / media (CyberChef gaps) - forensicsOps.js ====
  // Carrier bytes arrive as hex/base64/data-URL; images may also arrive as the
  // raw-RGBA "SIMG1:" carrier produced by the steganography ops (read-only import).
  { id: 'exif_extract', name: 'Extract EXIF', type: 'analysis', category: 'forensics', func: (input) => exifExtract(input) },
  { id: 'exif_remove', name: 'Remove EXIF', type: 'transform', category: 'forensics', func: (input, exifOutputFormat) => exifRemove(input, exifOutputFormat || 'hex'), params: ['exifOutputFormat'] },
  { id: 'qr_generate', name: 'Generate QR Code', type: 'transform', category: 'forensics', func: (input, qrErrorCorrection, qrOutput) => qrGenerate(input, qrErrorCorrection || 'M', qrOutput || 'svg'), params: ['qrErrorCorrection', 'qrOutput'] },
  { id: 'qr_parse', name: 'Parse QR Code', type: 'transform', category: 'forensics', func: (input, qrWidth, qrHeight) => qrParse(input, qrWidth, qrHeight), params: ['qrWidth', 'qrHeight'] },
  { id: 'ssdeep', name: 'SSDEEP / CTPH Fuzzy Hash', type: 'analysis', category: 'forensics', func: (input) => ssdeepHash(input) },
  { id: 'ssdeep_compare', name: 'SSDEEP Compare', type: 'analysis', category: 'forensics', func: (input, ssdeepOther) => ssdeepCompare(input, ssdeepOther), params: ['ssdeepOther'] },
  { id: 'carve_files', name: 'Embedded File Carver', type: 'analysis', category: 'forensics', func: (input, carveAction, carveIndex, carveFormat) => carveFiles(input, carveAction || 'report', carveIndex || 0, carveFormat || 'hex'), params: ['carveAction', 'carveIndex', 'carveFormat'] },
  { id: 'bit_plane_view', name: 'Bit-Plane / LSB Extract', type: 'analysis', category: 'forensics', func: (input, bitChannel, bitPlane, bitOrder) => bitPlaneView(input, bitChannel || 'r', bitPlane || '0', bitOrder || 'row'), params: ['bitChannel', 'bitPlane', 'bitOrder'] },
  { id: 'strings_extract', name: 'Strings', type: 'analysis', category: 'forensics', func: (input, stringsMinLen, stringsEncoding) => stringsExtract(input, minIntOrD(stringsMinLen, 4, 'Minimum length'), stringsEncoding || 'ascii'), params: ['stringsMinLen', 'stringsEncoding'] },
  { id: 'forensics_entropy_map', name: 'Entropy Map', type: 'analysis', category: 'forensics', func: (input, entropyBlockSize) => entropyMap(input, minIntOrD(entropyBlockSize, 256, 'Block size', 16)), params: ['entropyBlockSize'] },

  // ==== Executable / malware binary analysis - binary/binaryAnalysis.js ====
  // Input is a binary as hex / base64 / data-URL (auto-detected). Each op returns
  // a STRING report and never throws on malformed input. Complements forensics
  // (strings_extract, carve_files, forensics_entropy_map); disassembly + YARA
  // matching are deferred (need a verified wasm engine - see report).
  { id: 'pe_parse', name: 'PE / Portable Executable Parser', type: 'analysis', category: 'binary_analysis', func: (input) => peParse(input) },
  { id: 'elf_parse', name: 'ELF Parser', type: 'analysis', category: 'binary_analysis', func: (input) => elfParse(input) },
  { id: 'macho_parse', name: 'Mach-O Parser', type: 'analysis', category: 'binary_analysis', func: (input) => machoParse(input) },
  { id: 'imphash', name: 'Import Hash (imphash)', type: 'analysis', category: 'binary_analysis', func: (input) => peImphash(input) },
  { id: 'rich_header_hash', name: 'PE Rich Header Hash', type: 'analysis', category: 'binary_analysis', func: (input) => richHeaderHash(input) },
  { id: 'binary_capabilities', name: 'Binary Capability / Suspicious API Tagging', type: 'analysis', category: 'binary_analysis', func: (input) => binaryCapabilities(input) },
  { id: 'detect_compiler_packer', name: 'Compiler / Packer Detection', type: 'analysis', category: 'binary_analysis', func: (input) => detectCompilerPacker(input) },
  { id: 'extract_pdb_path', name: 'PDB / Build Path Extraction', type: 'analysis', category: 'binary_analysis', func: (input) => extractPdbPath(input) },
  { id: 'yara_generate', name: 'YARA Rule Generator', type: 'analysis', category: 'binary_analysis', func: (input, ruleName, maxStrings, minStringLen, includeImports, wideStrings) => yaraGenerate(input, ruleName || 'generated_rule', maxStrings || 20, minStringLen || 6, includeImports, wideStrings), params: ['ruleName', 'maxStrings', 'minStringLen', 'includeImports', 'wideStrings'] },

  // ==== Malware formats: MS Script Encoder (VBE/JSE) + Flask session (msDecoders.js) ====
  { id: 'vbe_decode', name: 'Microsoft Script Decoder (VBE/JSE)', type: 'decode', category: 'security', func: vbeDecode },
  { id: 'vbe_encode', name: 'Microsoft Script Encoder (VBE/JSE)', type: 'encode', category: 'security', func: vbeEncode },
  { id: 'flask_session_decode', name: 'Flask Session Decode', type: 'decode', category: 'security', func: flaskSessionDecode },
  { id: 'flask_session_verify', name: 'Flask Session Sign/Verify', type: 'crypto', category: 'security', func: flaskSessionVerify, params: ['flaskSecret', 'flaskMode', 'flaskSalt'] },

  // ==== Protobuf wire format + base-128 varint (protobuf.js) ====
  { id: 'protobuf_decode', name: 'Protobuf Decode (schemaless)', type: 'dataformat', category: 'dataformat', func: protobufDecodeRaw },
  { id: 'varint_encode', name: 'Varint Encode (LEB128)', type: 'encode', category: 'dataformat', func: varintEncode },
  { id: 'varint_decode', name: 'Varint Decode (LEB128)', type: 'decode', category: 'dataformat', func: varintDecode },

  // ==== TEA / XTEA / XXTEA legacy block ciphers (tea.js) ====
  { id: 'tea_encrypt', name: 'TEA Encrypt', type: 'cipher', category: 'crypto_legacy', func: teaEncrypt, params: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat', 'teaPadding'] },
  { id: 'tea_decrypt', name: 'TEA Decrypt', type: 'cipher', category: 'crypto_legacy', func: teaDecrypt, params: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat', 'teaPadding'] },
  { id: 'xtea_encrypt', name: 'XTEA Encrypt', type: 'cipher', category: 'crypto_legacy', func: xteaEncrypt, params: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat', 'teaPadding'] },
  { id: 'xtea_decrypt', name: 'XTEA Decrypt', type: 'cipher', category: 'crypto_legacy', func: xteaDecrypt, params: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat', 'teaPadding'] },
  { id: 'xxtea_encrypt', name: 'XXTEA Encrypt', type: 'cipher', category: 'crypto_legacy', func: xxteaEncrypt, params: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat', 'teaPadding'] },
  { id: 'xxtea_decrypt', name: 'XXTEA Decrypt', type: 'cipher', category: 'crypto_legacy', func: xxteaDecrypt, params: ['teaKey', 'teaRounds', 'teaEndian', 'teaFormat', 'teaPadding'] },

  // ==== OpenSSL EVP_BytesToKey MD5 KDF (evpBytesToKey.js) ====
  { id: 'derive_evp_key', name: 'Derive EVP Key (OpenSSL)', type: 'crypto', category: 'crypto', func: deriveEvpKey, params: ['evpSalt', 'evpKeyBits', 'evpIvBits', 'evpIterations', 'evpSaltFormat', 'evpKdf', 'evpPbkdf2Iter'] },
  { id: 'openssl_enc_encrypt', name: 'OpenSSL enc Encrypt', type: 'crypto', category: 'crypto', func: opensslEncEncrypt, params: ['osslPassword', 'osslCipher', 'osslDigest', 'osslPbkdf2', 'osslIter', 'osslSalt', 'osslOutFormat'] },
  { id: 'openssl_enc_decrypt', name: 'OpenSSL enc Decrypt', type: 'crypto', category: 'crypto', func: opensslEncDecrypt, params: ['osslPassword', 'osslCipher', 'osslDigest', 'osslPbkdf2', 'osslIter', 'osslInFormat', 'osslPlainFormat', 'osslDecSalt'] },
  // Self-contained analysis modules (see extensionOps.js)
  ...EXTENSION_OPS,
];

// ---------------------------------------------------------------------------
// Asymmetric key wiring (non-RSA families): which key family each key
// parameter takes ("<need>:<family>", read by the key field for its summary,
// Generate button and errors), the passphrase parameter for encrypted keys,
// the noble-based ECDSA / ECDH implementations, and the new ECDSA Verify and
// EC Keygen operations. Kept as one block so the catalogue entries above stay
// readable.
// ---------------------------------------------------------------------------
{
  const byId = (id) => operations.find((o) => o.id === id);
  const set = (id, patch) => { const op = byId(id); if (op) Object.assign(op, patch); };
  const fam = (id, keyUse, extraParams) => {
    const op = byId(id);
    if (!op) return;
    op.keyUse = { ...(op.keyUse || {}), ...keyUse };
    if (extraParams) op.params = [...(op.params || []), ...extraParams.filter((p) => !(op.params || []).includes(p))];
  };
  fam('ed25519_sign', { ed25519PrivateKey: 'private:ed25519' }, ['keyPassphrase']);
  fam('ed25519_verify', { ed25519PublicKey: 'public:ed25519' });
  fam('ed448_sign', { ed25519PrivateKey: 'private:ed448' }, ['keyPassphrase', 'edContext']);
  fam('ed448_verify', { ed25519PublicKey: 'public:ed448' }, ['edContext']);
  fam('x25519_derive', { peerPublicKey: 'public:x25519' }, ['keyPassphrase']);
  fam('x448_derive', { peerPublicKey: 'public:x448' }, ['keyPassphrase']);
  fam('dh_derive', { peerPublicKey: 'public:dh' }, ['keyPassphrase']);
  fam('ed25519ph_sign', { edPrivateKey: 'private:ed25519' });
  fam('ed25519ph_verify', { edPublicKey: 'public:ed25519' });
  fam('ed25519ctx_sign', { edPrivateKey: 'private:ed25519' });
  fam('ed25519ctx_verify', { edPublicKey: 'public:ed25519' });
  fam('ed448ph_sign', { edPrivateKey: 'private:ed448' }, ['edContext']);
  fam('ed448ph_verify', { edPublicKey: 'public:ed448' }, ['edContext']);
  fam('mlkem_decapsulate', { pqSecretKey: 'private:mlkem' });
  fam('mldsa_sign', { pqSecretKey: 'private:mldsa' });
  fam('mldsa_verify', { pqPublicKey: 'public:mldsa' });
  fam('slhdsa_sign', { pqSecretKey: 'private:slhdsa' });
  fam('slhdsa_verify', { pqPublicKey: 'public:slhdsa' });
  fam('falcon_sign', { pqSecretKey: 'private:falcon' });
  fam('falcon_verify', { pqPublicKey: 'public:falcon' });
  fam('hybrid_kem_decapsulate', { pqSecretKey: 'private:hybrid' });
  set('ecdsa_sign', { func: ecdsaSignNoble, params: ['privateKey', 'curve', 'hash', 'format', 'keyPassphrase'], keyUse: { privateKey: 'private:ec' } });
  set('ecdh_key_agreement', { func: ecdhNoble, params: ['privateKey', 'publicKey', 'curve', 'keyLength', 'format', 'keyPassphrase'], keyUse: { privateKey: 'private:ec', publicKey: 'public:ec' } });
  const at = operations.findIndex((o) => o.id === 'ecdsa_sign');
  if (at >= 0 && !byId('ecdsa_verify')) {
    operations.splice(at + 1, 0,
      { id: 'ecdsa_verify', name: 'ECDSA Verify', type: 'crypto', category: 'ecc', func: ecdsaVerifyNoble, params: ['ecdsaSignature', 'publicKey', 'curve', 'hash'], keyUse: { publicKey: 'public:ec' } },
      { id: 'ec_keygen', name: 'EC Keygen (ECDSA / ECDH)', type: 'crypto', category: 'ecc', func: ecKeygenNoble, params: ['curve'] });
  }
  // HMAC / MAC keys: explicit key format (default unchanged: HMAC text, MACs auto)
  const hmacOps = { hmac_md5: hashes.hmacMd5, hmac_sha1: hashes.hmacSha1, hmac_sha256: hashes.hmacSha256, hmac_sha512: hashes.hmacSha512 };
  for (const [id, fn] of Object.entries(hmacOps)) set(id, { func: (input, key, macKeyFormat) => fn(macKeyBytes(key, macKeyFormat, 'text'), input), params: ['key', 'macKeyFormat'] });
  const hmacOps2 = { hmac_sha224: macHmacSha224, hmac_sha384: macHmacSha384, hmac_sha3_256: macHmacSha3_256 };
  for (const [id, fn] of Object.entries(hmacOps2)) set(id, { func: (input, key, macKeyFormat) => fn(input, macKeyBytes(key, macKeyFormat, 'text')), params: ['key', 'macKeyFormat'] });
  for (const id of ['kmac128', 'kmac256', 'aes_cmac', 'gmac', 'siphash', 'poly1305']) {
    const op = byId(id);
    if (!op || op.params.includes('macKeyFormat')) continue;
    const orig = op.func;
    const keyIdx = op.params.indexOf(op.params.includes('polyKey') ? 'polyKey' : 'macKey');
    const n = op.params.length;
    op.params = [...op.params, 'macKeyFormat'];
    op.func = (input, ...args) => { const a = args.slice(0, n); a[keyIdx] = macKeyBytes(a[keyIdx], args[n], 'auto'); return orig(input, ...a); };
  }

  // Binary-capable value fields (paramDefsBinary.js): a format select is
  // APPENDED to the op's params (positional args do not shift). The default
  // format hands the op the value unchanged (stored recipes keep their
  // meaning); another format hands it the value's bytes (crypto/paramBytes.js).
  const binFormat = (ids, valueParam, formatParam, dflt, label) => {
    for (const id of ids) {
      const op = byId(id);
      if (!op || !op.params || op.params.includes(formatParam)) continue;
      const vi = op.params.indexOf(valueParam);
      if (vi < 0) continue;
      const orig = op.func;
      const n = op.params.length;
      op.params = [...op.params, formatParam];
      // hex-default fields go through the shared strict hex reader too
      // (separators allowed, a bad character named with its position)
      op.func = (input, ...args) => { const a = args.slice(0, n); a[vi] = hexStrictUnlessOther(bytesUnlessDefault(a[vi], args[n], dflt, label), args[n], dflt, label); return orig(input, ...a); };
    }
  };
  const encDec = (names) => names.flatMap((c) => [`${c}_encrypt`, `${c}_decrypt`]);
  // block ciphers: the IV format goes to the mode code (hex default, errors name the IV)
  // (padding appended after it: PKCS#7 default as before, or none; CTR in Mode)
  for (const algo of ['twofish', 'serpent', 'camellia', 'cast5', 'idea', 'rc5', 'rc6', 'sm4', 'aria', 'seed']) {
    for (const dir of ['encrypt', 'decrypt']) {
      const op = byId(`${algo}_${dir}`);
      if (!op || op.params.includes('blockPadding')) continue;
      const run = dir === 'encrypt' ? blockCipherEncrypt : blockCipherDecrypt;
      op.params = [...op.params.filter((p) => p !== 'blockIvFormat'), 'blockIvFormat', 'blockPadding'];
      op.func = (input, key, keyFormat, iv, blockMode, outputFormat, blockIvFormat, blockPadding) =>
        run(algo, input, { key, keyFormat, iv, ivFormat: blockIvFormat, mode: blockMode, outputFormat, padding: blockPadding });
    }
  }
  // DES / 3DES / Blowfish: IV, Mode (ECB default = before), IV format and padding appended
  for (const [id, run, extra] of [
    ['des_encrypt', desTransform, { mode: 'DES', operation: 'encrypt' }], ['des_decrypt', desTransform, { mode: 'DES', operation: 'decrypt' }],
    ['tripledes_encrypt', desTransform, { mode: '3DES', operation: 'encrypt' }], ['tripledes_decrypt', desTransform, { mode: '3DES', operation: 'decrypt' }],
    ['blowfish_encrypt', blowfishTransform, { operation: 'encrypt' }], ['blowfish_decrypt', blowfishTransform, { operation: 'decrypt' }],
  ]) {
    const op = byId(id);
    if (!op || op.params.includes('blockPadding')) continue;
    op.params = [...op.params, 'iv', 'blockMode', 'blockIvFormat', 'blockPadding'];
    op.func = (input, key, keyFormat, outputFormat, iv, blockMode, blockIvFormat, blockPadding) =>
      run(input, { key, keyFormat, outputFormat, iv, ivFormat: blockIvFormat, blockMode, padding: blockPadding, ...extra });
  }
  // AES: derived key length + HKDF info; decrypt also the GCM input layout,
  // nonce / tag sizes and a separate tag field
  for (const dir of ['encrypt', 'decrypt']) {
    const op = byId(`aes_${dir}`);
    if (!op || op.params.includes('aesKdfLength')) continue;
    const base = op.params.length;
    const extra = dir === 'encrypt' ? ['aesKdfLength', 'hkdfInfo'] : ['aesKdfLength', 'hkdfInfo', 'aeadLayout', 'aeadNonceSize', 'aeadTagSize', 'aeadTag', 'aeadTagFormat'];
    op.params = [...op.params, ...extra];
    op.func = (input, ...a) => {
      const [key, iv, mode, keyFormat, keyDerivation, salt, iterations, associatedData, outputFormat, ivFormat, saltFormat, aadFormat, plainFormat] = a;
      const [kdfLength, hkdfInfo, layout, nonceSize, tagSize, tag, tagFormat] = a.slice(base);
      return aesTransform(input, { key, iv, mode: mode || 'GCM', keyFormat, keyDerivation, salt, iterations, associatedData, outputFormat, ivFormat, saltFormat, aadFormat,
        ...(dir === 'decrypt' ? { plainFormat, layout, nonceSize, tagSize, tag, tagFormat } : {}), kdfLength, hkdfInfo, operation: dir });
    };
  }
  // AEAD decrypt: input layout, nonce / tag sizes, separate tag (AES-SIV also a nonce)
  for (const id of ['chacha20_poly1305_decrypt', 'xchacha20_poly1305_decrypt', 'aes_siv_decrypt']) {
    const op = byId(id);
    if (!op || op.params.includes('aeadLayout')) continue;
    op.params = [...op.params, 'aeadLayout', 'aeadNonceSize', 'aeadTagSize', 'aeadTag', 'aeadTagFormat', ...(id === 'aes_siv_decrypt' ? ['nonce', 'nonceFormat'] : [])];
  }
  // salsa20 / xsalsa20 read keyFormat / nonceFormat themselves (errors give the decoded length)
  binFormat(encDec(['gost_magma', 'kuznyechik']), 'key', 'keyFormat', 'hex', 'Key');
  binFormat(['aes_key_wrap', 'aes_key_unwrap'], 'kek', 'kekFormat', 'hex', 'KEK');
  binFormat(['gmac'], 'macIv', 'macIvFormat', 'auto', 'IV');
  binFormat(['kmac128', 'kmac256', 'cshake128', 'cshake256', 'tuplehash128', 'tuplehash256', 'parallelhash128', 'parallelhash256'], 'customization', 'customFormat', 'text', 'Customization');
  binFormat(encDec(['tea', 'xtea', 'xxtea']), 'teaKey', 'teaKeyFormat', 'hex', 'Key');
  binFormat(['rsa_encrypt', 'rsa_decrypt', 'rsa_oaep_encrypt', 'rsa_oaep_decrypt'], 'oaepLabel', 'labelFormat', 'text', 'OAEP label');
  binFormat(['ed25519ctx_sign', 'ed25519ctx_verify', 'ed448_sign', 'ed448_verify', 'ed448ph_sign', 'ed448ph_verify'], 'edContext', 'contextFormat', 'text', 'Context');
  binFormat(['scrypt_hash', 'argon2_hash', 'aes_key_from_password'], 'salt', 'saltFormat', 'text', 'Salt');
  binFormat(['bcrypt_hash'], 'salt', 'bcryptSaltFormat', 'text', 'Salt');
  binFormat(['hmac_drbg'], 'seed', 'seedFormat', 'text', 'Seed');
  binFormat(['xor_multikey_encode', 'xor_multikey_decode'], 'keyStr', 'textKeyFormat', 'text', 'Key');
  binFormat(['flask_session_verify'], 'flaskSecret', 'flaskSecretFormat', 'text', 'Secret');
  binFormat(['macaroon_inspect'], 'viewersMacaroonKey', 'macaroonKeyFormat', 'text', 'Root key');
  // Kerberos: text = password (RC4 also a 32-hex NT hash); other formats = the raw key
  for (const [id, fn] of [['kerberos_encrypt', ciphers.kerberosEncrypt], ['kerberos_decrypt', ciphers.kerberosDecrypt]]) {
    const op = byId(id);
    if (op && !op.params.includes('kerberosKeyFormat')) set(id, { params: [...op.params, 'kerberosKeyFormat'], func: (input, key, keyType, kerberosKeyFormat) => fn(input, key, keyType, 0, kerberosKeyFormat) });
  }
  // JWT: the secret format applies to HS* only, so jwt.js reads it (it knows the alg)
  for (const id of ['jwt_sign', 'jwt_verify']) { const op = byId(id); if (op && !op.params.includes('jwtSecretFormat')) op.params = [...op.params, 'jwtSecretFormat']; }
}

// Helper function to get operation by ID
export function getOperation(id) {
  return operations.find(op => op.id === id);
}

// Helper function to get operations by category
export function getOperationsByCategory(category) {
  return operations.filter(op => op.category === category);
}

// Helper function to get operations by type
export function getOperationsByType(type) {
  return operations.filter(op => op.type === type);
}

// Define parameter types for specific operations (shared by conversion functions)
const parameterTypes = {
    // PowerShell EncodedCommand encode prefix flag (default false).
    // NOTE: decode's autoUnwrap defaults TRUE and is intentionally left out of
    // parameterTypes so an omitted value falls through to the function's
    // default; the checkbox UI always sends a real boolean anyway.
    pwshPrefix: 'boolean',
    // Parametric CRC catalogue (crc/misc agent)
    crcWidth: 'integer',
    crcRefIn: 'boolean',
    crcRefOut: 'boolean',
    // Classical/CTF ciphers (ctf area)
    hillBlockSize: 'integer',
    rowShift: 'integer',
    baseRadix: 'integer',
    vicPersonal: 'integer',
    // Coreutils text suite (sort/uniq/comm/shuf/seq/fmt/pr/split/numfmt)
    sortField: 'integer',
    sortSeed: 'integer',
    reverse: 'boolean',
    sortUniqueFlag: 'boolean',
    sortIgnoreCase: 'boolean',
    sortStable: 'boolean',
    uniqCount: 'boolean',
    uniqRepeated: 'boolean',
    uniqUniqueOnly: 'boolean',
    uniqIgnoreCase: 'boolean',
    uniqSkipFields: 'integer',
    uniqSkipChars: 'integer',
    presort: 'boolean',
    commSuppress1: 'boolean',
    commSuppress2: 'boolean',
    commSuppress3: 'boolean',
    commIgnoreCase: 'boolean',
    shufSeed: 'integer',
    shufCount: 'integer',
    fmtWidth: 'integer',
    prColumns: 'integer',
    prWidth: 'integer',
    splitLines: 'integer',

    // Crypto operations that need integer parameters
    saltLength: 'integer',
    shift: 'integer',
    a: 'integer',
    b: 'integer',
    keySize: 'integer',
    iterations: 'integer',
    keyLength: 'integer',
    length: 'integer',
    N: 'integer',
    r: 'integer',
    p: 'integer',
    memory: 'integer',
    parallelism: 'integer',
    shifts: 'integer',
    maxKeyLength: 'integer',
    // Advanced cryptanalysis (homophonic solver, transposition grid)
    hcRestarts: 'integer',
    hcIterations: 'integer',
    ntMaxPeriod: 'integer',
    rows: 'integer',
    cols: 'integer',
    gridRowStep: 'integer',
    gridColStep: 'integer',
    aesKeySize: 'integer',
    bytesPerLine: 'integer',
    groupSize: 'integer',
    indentSize: 'integer',
    intensity: 'integer',
    // TEA family + OpenSSL EVP KDF (malware formats / legacy ciphers)
    teaRounds: 'integer',
    evpKeyBits: 'integer',
    evpIvBits: 'integer',
    evpIterations: 'integer',
    // MAC integer params
    outputBits: 'integer',
    blockSize: 'integer',
    // Crypto attack toolkit integer params
    originalLength: 'integer',
    ecbBlockSize: 'integer',
    rsaBound: 'integer',
    xorMaxKeyLen: 'integer',
    // Primitive construction kit integer params
    gfExponent: 'integer',
    roundIndex: 'integer',
    rotateAmount: 'integer',
    bitWidth: 'integer',
    bitsPerSymbol: 'integer',
    interleaveColumns: 'integer',
    splitBlockSize: 'integer',
    padBlockSize: 'integer',
    stateRows: 'integer',
    stateCols: 'integer',
    wordSize: 'integer',
    rconIndex: 'integer',
    lfsrWidth: 'integer',

    // String parameters
    salt: 'string',
    info: 'string',
    hash: 'string',
    key: 'string',
    nonce: 'string',
    associatedData: 'string',
    privateKey: 'string',
    publicKey: 'string',
    curve: 'string',
    format: 'string',
    variant: 'string',
    outputFormat: 'string',
    numberBase: 'string',
    vsBaseChar: 'string',
    zwCover: 'string',
    confusablesOutput: 'string',
    // Stego format tooling (stegFormats.js): integer params. bytesFormat /
    // enhance / wsCover are string selects; enhanceAmount / elaScale are floats
    // parsed inside the funcs, so they stay out of this integer map.
    pngMaxDim: 'integer',
    elaQuality: 'integer',

    // Boolean parameters
    includeUppercase: 'boolean',
    includeLowercase: 'boolean',
    includeNumbers: 'boolean',
    includeSymbols: 'boolean',
    uppercase: 'boolean',
    
    // Additional parameters
    base: 'integer',
    fromBase: 'integer',

    // Forensics / media (forensicsOps.js)
    qrWidth: 'integer',
    qrHeight: 'integer',
    carveIndex: 'integer',
    stringsMinLen: 'integer',
    entropyBlockSize: 'integer',
    // StegSolve/zsteg filter suite (stego_tools)
    planeIndex: 'integer',
    colorSeed: 'integer',
    colorThreshold: 'integer',
    zstegMinRun: 'integer',
    // Steganalysis (steganography/steganalysis.js). overlap is a FLOAT (kept out
    // of parameterTypes, parsed in-func); logScale is a default-TRUE boolean (kept
    // out so an omitted value falls through to the function default).
    fftSize: 'integer',

    // Executable / malware binary analysis (binary/binaryAnalysis.js)
    maxStrings: 'integer',
    minStringLen: 'integer',
    includeImports: 'boolean',
    wideStrings: 'boolean',

    // Networking parsers (netparse.js)
    ipExpandLimit: 'integer',
    groupPrefix: 'integer',

    // Password / hash cracking
    maxAttempts: 'integer'
  };

// Parameter type conversion for cryptographic operations
function convertParameterType(value, paramName) {
  const targetType = parameterTypes[paramName];
  
  if (!targetType) {
    return value; // No conversion needed
  }
  
  switch (targetType) {
    case 'integer':
      const num = parseInt(value);
      return isNaN(num) ? undefined : num;
    case 'boolean':
      return Boolean(value === true || value === 'true' || value === '1');
    case 'string':
    default:
      return String(value || '');
  }
}

// Enhanced parameter conversion with defaults
function convertParameterTypeEnhanced(value, paramName, operationId) {
  // Skip conversion if value is already proper type
  if (typeof value === 'number' && parameterTypes[paramName] === 'integer') {
    return value;
  }
  if (typeof value === 'boolean' && parameterTypes[paramName] === 'boolean') {
    return value;
  }
  
  // Use existing conversion function
  const converted = convertParameterType(value, paramName, operationId);
  
  // Legacy fallbacks, only for parameters without a declared default (the
  // schema already applied the declared default to an absent value; an empty
  // optional value stays empty).
  if ((converted === undefined || converted === null) && !hasOwnDefault(operationId, paramName)) {
    const defaults = {
      keySize: 256,
      aesKeySize: 256,
      iterations: 100000,
      length: 32,
      keyLength: 32,
      salt: 'salt',
      info: 'info',
      hash: 'SHA-256',
      N: 16384,
      r: 8,
      p: 1,
      memory: 65536,
      parallelism: 4,
      variant: 'argon2id',
      curve: 'P-256',
      format: 'base64',
      shift: 3,
      a: 5,
      b: 8,
      base: 2,
      fromBase: 16,
      uppercase: false
    };
    
    return defaults[paramName] !== undefined ? defaults[paramName] : value;
  }
  // an empty optional integer stays empty ('' = auto / none for the operation)
  if (converted === undefined || converted === null) return value;
  return converted;
}

// Raw browser crypto engine errors ("Failed to execute 'deriveBits' on
// 'SubtleCrypto': Pbkdf2Params: iterations: Outside of numeric range") are
// translated into a short, readable reason.
function engineMessage(m) {
  const sc = /Failed to execute '(\w+)' on 'SubtleCrypto':\s*(.*)$/s.exec(m);
  if (!sc) return m;
  const inner = sc[2].trim();
  const field = /(\w+Params)?:?\s*(\w+):\s*(Outside of numeric range|Value is outside)/i.exec(inner);
  if (field) return `the browser crypto engine rejected "${field[2]}": value out of range`;
  if (/OperationError|operation-specific reason/i.test(inner) || !inner) return 'the browser crypto engine rejected the operation (wrong key, tag or parameters)';
  return `the browser crypto engine rejected the parameters: ${inner.replace(/^\w+Params:\s*/, '')}`;
}

// Main function to apply an operation
export async function applyOperation(operationId, input, params = {}) {
  const operation = getOperation(operationId);
  if (!operation) {
    throw new Error(`Operation ${operationId} not found`);
  }

  // Attached files kept as bytes reach parameters in their declared form.
  if (params && typeof params === 'object' && Object.values(params).some((v) => isBytesValue(v))) params = adaptParamBytes(operation, params);
  // A bytes value (uploaded file, binary result of an earlier step) is handed
  // over in the representation this operation reads (src/lib/pipeline).
  if (isBytesValue(input)) {
    const adapted = await adaptInput(input, operation, { mediaConverter: bytesToMediaCarrier });
    if (adapted.impl) return adapted.impl(adapted.input, params || {});
    input = adapted.input;
  }

  try {
    if (operation.params) {
      // Always use positional dispatch - pass converted params as individual arguments
      // legacyParams: { oldName: newName } keeps recipes written against an
      // older parameter list working (the old value is used when the new one is empty).
      const legacy = operation.legacyParams || null;
      const args = operation.params.map(param => {
        let rawValue = params[param];
        if (legacy && (rawValue === undefined || rawValue === '')) {
          for (const [oldName, newName] of Object.entries(legacy)) {
            if (newName === param && params[oldName] !== undefined && params[oldName] !== '') rawValue = params[oldName];
          }
        }
        // A parameter hidden by showIf / visibleIf is not sent: it runs as
        // absent (its default), whatever value a recipe stored for it.
        if (!paramVisible(operationId, param, params)) rawValue = undefined;
        // Empty -> the parameter's declared default (the one the field shows);
        // booleans coerced to the form the operation expects; a non-numeric
        // value for a number parameter is an error naming the field.
        rawValue = resolveParamValue(operationId, param, rawValue);
        return convertParameterTypeEnhanced(rawValue, param, operationId);
      });
      return await operation.func(input, ...args);
    } else {
      return await operation.func(input);
    }
  } catch (error) {
    console.error(`Operation ${operationId} failed:`, error);
    const msg = engineMessage(error && error.message !== undefined ? String(error.message) : String(error));
    const wrapped = new Error(`Failed to apply ${operation.name}: ${msg}`);
    wrapped.details = msg;
    throw wrapped;
  }
}

// ---------------------------------------------------------------------------
// Sequence engine: loops / sub-sequences
// ---------------------------------------------------------------------------
// A recipe step is either a plain operation ({ id, name, type, params }) or a
// loop ({ kind:'loop', mode:'repeat'|'forEach', steps:[...child steps...] }).
// Loops are NESTABLE. repeat runs the child sub-sequence `times` times; forEach
// splits the input by `delimiter` (default newline, empty = per character),
// maps the children over each item and joins with `join`. iterationParams[i]
// patches child params on iteration i (e.g. precomputed AES round keys).
//
// The engine itself lives in ./pipeline/pipeline.js (runSteps): values are
// strings or bytes values, each step's input is adapted to what the operation
// reads, results are normalised, an "Error: ..." report or a thrown error stops
// the run at that step with a readable message, the run yields to the browser
// between steps and can be cancelled. Every loop pass counts against a cap that
// is also checked before running when the iteration count is known.
export const MAX_LOOP_ITERATIONS = 10000;

export function isLoopStep(step) {
  return !!step && step.kind === 'loop';
}

/**
 * Run a recipe and return the full result: { ok, value, error, lastGood,
 * notes, stats, plan } (see runSteps). `value` is a string or a bytes value.
 * options: { signal, onProgress, sliceMs, maxIterations }.
 */
export async function runRecipe(input, operationChain, options = {}) {
  return runSteps(input, Array.isArray(operationChain) ? operationChain : [], {
    getOp: getOperation,
    invoke: (op, value, params) => applyOperation(op.id, value, params),
    mediaConverter: bytesToMediaCarrier,
    maxIterations: MAX_LOOP_ITERATIONS,
    // Whether a parameter still has its default value (explicit choices win).
    paramIsDefault: (opId, name, value) => value === undefined || value === '' || value === paramDefault(opId, name),
    ...options,
  });
}

/**
 * Run one operation on a pipeline value (string or bytes value) through the
 * same typed path as recipes (adapter, bytes bridge, normaliser, errors) and
 * return the resulting value. Throws an Error with a readable message and the
 * original text in `.details`. Used by the Graph view.
 */
// Optional executor for UI callers (the execution worker, see
// pipeline/execution.js); Node and the worker itself run inline.
// The executor (execution.js) and the text the user typed live in
// pipeline/runtimeRef.js so the page can set them without loading this module:
// a Graph node fed with exactly the typed value reads typed input.
export { setExecutor, setTypedInput } from './pipeline/runtimeRef.js';

export async function applyStep(operationId, value, params = {}, opts = {}) {
  const r = await (runtime.executor || runRecipe)(value, [{ id: operationId, params: params || {} }], { sliceMs: Infinity, typedInput: typeof value === 'string' && value === runtime.typedInput, ...(opts && opts.signal ? { signal: opts.signal } : {}) });
  if (!r.ok) {
    const err = new Error(r.error.message);
    err.details = r.error.details;
    if (typeof r.error.safeMessage === 'string') err.safeMessage = r.error.safeMessage;
    err.opId = r.error.opId;
    throw err;
  }
  return r.value;
}

/**
 * One Graph node with run variables: { value, variables } where `variables`
 * are the runtime variables the step stored (storeAs) - see runSteps.
 * opts: { variables: { name: { value, format, secret } }, storeAs }.
 */
export async function runStepWithVariables(operationId, value, params = {}, opts = {}) {
  const step = { id: operationId, params: params || {}, ...(opts.storeAs ? { storeAs: opts.storeAs } : {}) };
  const r = await (runtime.executor || runRecipe)(value, [step], { sliceMs: Infinity, variables: opts.variables || {}, typedInput: typeof value === 'string' && value === runtime.typedInput, ...(opts.signal ? { signal: opts.signal } : {}) });
  if (!r.ok) {
    const err = new Error(r.error.message);
    err.details = r.error.details;
    if (typeof r.error.safeMessage === 'string') err.safeMessage = r.error.safeMessage;
    err.opId = r.error.opId;
    throw err;
  }
  return { value: r.value, variables: r.variables || [], notes: (r.notes || []).map((n) => n.text) };
}

/** runRecipe that returns the final value or throws (Graph loop nodes). */
export async function runRecipeValue(value, operationChain, opts = {}) {
  const r = await (runtime.executor || runRecipe)(value, operationChain, { sliceMs: Infinity, ...(opts && opts.signal ? { signal: opts.signal } : {}), ...(opts && opts.variables ? { variables: opts.variables } : {}) });
  if (!r.ok) {
    const err = new Error(`${stepLabel(r.error.path, r.error.opName)}: ${r.error.message}`);
    err.details = r.error.details;
    if (typeof r.error.safeMessage === 'string') err.safeMessage = `${stepLabel(r.error.path, r.error.opName)}: ${r.error.safeMessage}`;
    err.opId = r.error.opId;
    throw err;
  }
  return r.value;
}

// Function to chain multiple operations. Returns a string (binary results as a
// lossless base64 data URL) and throws on the first failing step.
export async function chainOperations(input, operationChain) {
  const r = await runRecipe(input, operationChain);
  if (!r.ok) {
    const err = new Error(`${stepLabel(r.error.path, r.error.opName)}: ${r.error.message}`);
    err.details = r.error.details;
    err.result = r;
    throw err;
  }
  // A binary result keeps the op's own hex text when it had one (compressors).
  if (r.lastGood && r.lastGood.value === r.value && r.lastGood.sourceText) return r.lastGood.sourceText;
  return valueToLegacyString(r.value);
}

// Main exports organized by category
export const encoder = {
  // Most popular operations (top priority)
  popular: encoders.popular,
  
  // Core categories
  base: encoders.base,
  base_extended: encoders.base_extended,
  binary: encoders.binary,
  decimal: encoders.decimal,
  serialization: encoders.serialization,
  url: encoders.url,
  unicode: encoders.unicode,
  html: encoders.html,
  javascript: encoders.javascript,
  sql: encoders.sql,
  php: encoders.php,
  powershell: encoders.powershell,
  advanced: encoders.advanced,
  case: encoders.case
};

export const decoder = {
  base: decoders.base,
  base_extended: decoders.base_extended,
  binary: decoders.binary,
  decimal: decoders.decimal,
  serialization: decoders.serialization,
  url: decoders.url,
  unicode: decoders.unicode,
  html: decoders.html,
  javascript: decoders.javascript,
  sql: decoders.sql,
  php: decoders.php,
  powershell: decoders.powershell,
  advanced: decoders.advanced
};

export const cipher = {
  // Most popular ciphers
  popular: {
    rot13: ciphers.rot13,
    caesar: ciphers.caesar,
    xorCipher: ciphers.xorCipher,
    vigenereEncode: ciphers.vigenereEncode,
    vigenereDecode: ciphers.vigenereDecode
  },
  
  // Organized categories from ciphers.js
  classical: ciphers.classical,
  xor: ciphers.xor,
  polyalphabetic: ciphers.polyalphabetic,
  mathematical: ciphers.mathematical,
  grid: ciphers.grid,
  transposition: ciphers.transposition,
  steganographic: ciphers.steganographic,
  numeric: ciphers.numeric,
  modern: ciphers.modern
};

export const hash = {
  // Most popular hashes
  popular: hashes.popular,
  
  // Organized categories from hashes.js
  basic: hashes.basic,
  ntlm: hashes.ntlm,
  database: hashes.database,
  pbkdf2: hashes.pbkdf2,
  unix: hashes.unix,
  windows: hashes.windows,
  network: hashes.network,
  cisco: hashes.cisco,
  modern: hashes.modern,
  cracking: hashes.cracking
};

// CyberChef-inspired magic operations
export const recipes = {
  // Multi-operation recipes
  multiHash: magic.multiHash,
  multiEncode: magic.multiEncode,
  
  // Detection operations
  detectHash: magic.detectHash,
  detectEncoding: magic.detectEncoding,
  detectFormat: magic.detectFormat,
  
  // Magic auto-processing
  magicRecipe: magic.magicRecipe,
  cyberChefMagic: magic.cyberChefMagic,
  
  // Analysis
  analyzeEntropy: magic.analyzeEntropy,
  
  // Convenience combinations
  hashAndEncode: magic.hashAndEncode,
  identifyAndProcess: magic.identifyAndProcess
};

// Text and data analysis operations
export const analyze = {
  frequency: analysis.frequencyAnalysis,
  indexOfCoincidence: analysis.indexOfCoincidence,
  chiSquared: analysis.chiSquaredTest,
  ngrams: analysis.ngramAnalysis,
  hamming: analysis.hammingDistance,
  levenshtein: analysis.levenshteinDistance,
  byteFrequency: analysis.byteFrequencyAnalysis,
  detectLanguage: analysis.detectLanguage
};

// Bitwise operations
export const bits = {
  xor: bitwise.bitwiseXOR,
  and: bitwise.bitwiseAND,
  or: bitwise.bitwiseOR,
  not: bitwise.bitwiseNOT,
  shiftLeft: bitwise.bitShiftLeft,
  shiftRight: bitwise.bitShiftRight,
  rotateLeft: bitwise.rotateLeft,
  rotateRight: bitwise.rotateRight,
  hammingWeight: bitwise.hammingWeight,
  toBinary: bitwise.toBinary
};

// Circuit operations
export const circuit = {
  DataCircuit: DataCircuit,
  createCircuit: () => new DataCircuit(),
  addNode: (circuit, id, config) => circuit.addNode(id, config),
  connect: (circuit, fromNode, toNode, config) => circuit.connect(fromNode, toNode, config),
  execute: (circuit, inputData) => circuit.execute(inputData)
};

// Sequencing operations
export const sequence = {
  SequenceController: SequenceController,
  createController: (circuit) => new SequenceController(circuit),
  linear: (steps) => ({ type: 'linear', steps }),
  parallel: (steps) => ({ type: 'parallel', steps }),
  conditional: (condition, ifSteps, elseSteps) => ({ type: 'conditional', condition, ifSteps, elseSteps }),
  loop: (steps, count) => ({ type: 'loop', steps, count })
};

// Dual view operations
export const dualview = {
  DualViewManager: DualViewManager,
  createManager: () => new DualViewManager(),
  initLinear: (manager, recipe) => manager.initializeLinear(recipe),
  toGraph: (manager) => manager.convertToGraph(),
  toLinear: (manager) => manager.convertToLinear(),
  canConvert: (manager) => manager.canConvertToLinear()
};

// Compression operations
export const compress = {
  gzip: {
    compress: compression.gzipCompress,
    decompress: compression.gzipDecompress
  },
  deflate: {
    compress: compression.deflateCompress,
    decompress: compression.deflateDecompress
  },
  lzstring: {
    compress: compression.lzStringCompress,
    decompress: compression.lzStringDecompress
  },
  rle: {
    compress: compression.rleCompress,
    decompress: compression.rleDecompress
  },
  analysis: compression.compressionAnalysis
};

// Data format operations
export const dataFormat = {
  csv: {
    toJson: dataformat.csvToJson,
    validate: dataformat.csvValidate
  },
  json: {
    validate: dataformat.jsonValidate,
    minify: dataformat.jsonMinify,
    beautify: dataformat.jsonBeautify,
    toXml: dataformat.jsonToXml,
    toCsv: dataformat.jsonToCsv,
    query: dataformat.jPathQuery
  },
  xml: {
    beautify: dataformat.xmlBeautify,
    minify: dataformat.xmlMinify,
    toJson: dataformat.xmlToJson,
    validate: dataformat.xmlValidate,
    query: dataformat.xPathQuery
  },
  yaml: {
    toJson: dataformat.yamlToJson
  }
};

// Extraction operations
export const extract = {
  urls: extraction.extractURLs,
  emails: extraction.extractEmails,
  ips: extraction.extractIPs,
  hashes: extraction.extractHashes,
  domains: extraction.extractDomains,
  phones: extraction.extractPhoneNumbers,
  macs: extraction.extractMACAddresses,
  uuids: extraction.extractUUIDs,
  base64: extraction.extractBase64,
  coordinates: extraction.extractCoordinates,
  bitcoin: extraction.extractBitcoinAddresses,
  all: extraction.extractAll,
  stats: extraction.extractionStats
};

// Date and time operations
export const time = {
  fromUnix: datetime.fromUnixTimestamp,
  toUnix: datetime.toUnixTimestamp,
  fromFiletime: datetime.fromWindowsFiletime,
  toFiletime: datetime.toWindowsFiletime,
  parseFormats: datetime.parseDateFormats,
  duration: datetime.calculateDuration,
  generate: datetime.generateTimestamps
};

// Networking operations
export const network = {
  parseIP: networking.parseIPAddress,
  cidrToRange: networking.cidrToRange,
  parseUserAgent: networking.parseUserAgent,
  generateIPRange: networking.generateIPRange,
  analyzePort: networking.analyzePort
};

// Variable operations
export const variables = {
  VariableManager: VariableManager,
  createManager: () => new VariableManager(),
  operations: variableOperations,
  sinks: sinkOperations
};

// Legacy exports for backward compatibility
export { encoders, decoders, ciphers, hashes, magic, analysis, datetime, networking, crypto, CryptoAPI, CryptoAPIClient, RecipeManager, bitwise, compression, dataformat, extraction };
export { DataCircuit, SequenceController, DualViewManager, VariableManager };

// All-in-one export for comprehensive access
export const cyberEncoder = {
  encode: encoder,
  decode: decoder,
  cipher: cipher,
  hash: hash,
  recipes: recipes,
  analyze: analyze,
  time: time,
  network: network,
  crypto: crypto,
  bits: bits,
  circuit: circuit,
  sequence: sequence,
  dualview: dualview,
  compress: compress,
  dataFormat: dataFormat,
  extract: extract,
  variables: variables
};