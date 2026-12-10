// End-to-end test via Vite SSR to resolve imports properly
import { createServer } from 'vite';
import { webcrypto, generateKeyPairSync } from 'crypto';
import { readFileSync as _readFileSync } from 'fs';

// Polyfill browser APIs
Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const server = await createServer({ server: { middlewareMode: true } });
const mod = await server.ssrLoadModule('./src/lib/index.js');
const { operations, applyOperation } = mod;

const testInput = 'Hello World';
const hexInput = '48656c6c6f20576f726c64';
const numberInput = '42';
const jsonInput = '{"key":"value"}';
const urlInput = 'https://example.com/path?q=test&x=1#frag';
const multilineInput = 'line1\nline2\nline3\nline4\nline5';
const shellcodeInput = '\\x31\\xc0\\x50\\x68\\x2f\\x2f\\x73\\x68';
const emailHeaderInput = 'From: alice@example.com\nTo: bob@test.com\nSubject: Test\nReceived: from mail.example.com\nAuthentication-Results: spf=pass';
const jwtInput = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
const timestampInput = '1700000000';
const domainInput = 'example.com';
const cookieInput = 'session=abc123; Path=/; Secure; HttpOnly';
const httpHeaders = 'HTTP/1.1 200 OK\nContent-Type: text/html\nX-Frame-Options: DENY';

// Key/certificate format fixtures (openssl-generated)
const kfEcPub = '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEap+U5EXLu44vQRCtnTtXTFIAMjO0\nH9ZfEStAtL3+fyRkZQa2+iuicK3vxhN1ZddZX6Wuz7XLMR/INssbkIeMkg==\n-----END PUBLIC KEY-----';
const kfRsaPub = '-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAw/7vN9SUsYSSl/XSV/4T\nDqYws6PF9OBYBPaiprtCdOOiqePv/l7c2SAM6wQtV0Btkpj8nU9RLMJtbZpfzFsR\nMA9cyZFjnj6C2NvoB0WTNTKY4mODoZuDhIiFSJEg2PwVIMxnRrTdu/dazFJ6A662\ndR7vi6aFgfVT1J/L75Rpap480v84gVCECOsvQk/z//BzNP6Do3sZsIrVZ8OE6O7N\nfIT31eNS4QdDINnbKd/OpPddQTZmJQiF3li/cs1/SNpvYGFZML/JM2i6eDaesw3V\nq0wYgE4I8vMwQVbTlOYc1We9WMYWbv24RBRsAXRE516kqTB/cSg4tWih080a972z\nrQIDAQAB\n-----END PUBLIC KEY-----';
const kfEcCert = '-----BEGIN CERTIFICATE-----\nMIIBxDCCAWugAwIBAgIUIGEcPgvSNWSTRg1tvacdTSKlL60wCgYIKoZIzj0EAwIw\nODELMAkGA1UEBhMCUEwxEjAQBgNVBAoMCUJheXNlYyBFQzEVMBMGA1UEAwwMZWMu\nYmF5c2VjLmV1MB4XDTI0MDEwMTAwMDAwMFoXDTM0MDEwMTAwMDAwMFowODELMAkG\nA1UEBhMCUEwxEjAQBgNVBAoMCUJheXNlYyBFQzEVMBMGA1UEAwwMZWMuYmF5c2Vj\nLmV1MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEap+U5EXLu44vQRCtnTtXTFIA\nMjO0H9ZfEStAtL3+fyRkZQa2+iuicK3vxhN1ZddZX6Wuz7XLMR/INssbkIeMkqNT\nMFEwHQYDVR0OBBYEFOX4RxTV0k/qVEitrT317f1pqySsMB8GA1UdIwQYMBaAFOX4\nRxTV0k/qVEitrT317f1pqySsMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwID\nRwAwRAIgIptUNAARPdZiVVXFnl9VNUCCBp5JMNVJy28944puYh4CID4UNY+ZFsS1\nSMUYL4D9gP7fOAtt56NNC1Dt8y2N/qel\n-----END CERTIFICATE-----';
const kfCsr = '-----BEGIN CERTIFICATE REQUEST-----\nMIICtTCCAZ0CAQAwNjELMAkGA1UEBhMCUEwxDzANBgNVBAoMBkJheXNlYzEWMBQG\nA1UEAwwNY3NyLmJheXNlYy5ldTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoC\nggEBALfbU5830X5fXPMq/yW6TkWtp9le7OAsXBMq9mGCTIXZm4DL/wU1pOrMxPwZ\naJ1Sangz3lXph1k7kotKpkW9CaDNoeuMp+jBmjxZgh4jNYWClhHwcyWq3TnKWFuf\nz4oVOeRSQV9Z/mgq7/OUm/c9gPjE5aCorPycKSwkGAUJYIH+SXvlVpKcsNa4/pIZ\nZqycT3MbtXaKxqyTN+iL5p+3MHoe1a2UDAGor/Czeczhip7F2gF+eNe+2CG+6M9R\nUI6vg9YlFL198wdCIc/6O9yGVheiHl/YKUKRbsVP58gGQCteFPdy0kDUrDP/p+tJ\nxLX4YstskG0F6Ks+WvWdBuK8hWUCAwEAAaA6MDgGCSqGSIb3DQEJDjErMCkwJwYD\nVR0RBCAwHoINY3NyLmJheXNlYy5ldYINYWx0LmJheXNlYy5ldTANBgkqhkiG9w0B\nAQsFAAOCAQEAfub1ETl3y9vfK0niwHokZjnj7EEFsxKz3Q6gN1dQSq6tLH9XXkEX\nAgnc/Lx5SGZ0ipWSrGN5DI0Vdr42FqW1qqGQsOPDFFmZhRSxsSPsz3H647gNnaIX\nPPL/ipExPYlSI+Og4bE9hl6v6BxKKBqnS+PVLqvuVVo1nlZikk584DjgCeNKLXmK\n1BnZVQ/L9zcOim5f+q52Jv4ep7OMUQwoNw3rz1g89B5VhcE0gZnKTag5+/4B8lV3\nTZLVI30ZErnDLZz+VVj3KgxMYP8EJxQ9w7w6S6kKonQggJRxanlvCFyt5xfG0MvF\nFpN5I9OlK+J+PMoT//WX1iA2qwugOnGyRw==\n-----END CERTIFICATE REQUEST-----';

const skipOps = new Set([
  'aes_encrypt', 'aes_decrypt', 'rsa_encrypt', 'rsa_decrypt',
  'envelope_encrypt', 'envelope_decrypt', 'password_encrypt', 'password_decrypt',
  'compress_encrypt', 'decrypt_decompress', 'sign_message', 'verify_signature',
  'enhanced_envelope_encrypt', 'enhanced_envelope_decrypt',
  'ecdsa_sign', 'ecdh_key_agreement', 'chacha20_poly1305_encrypt',
  'salsa20_decrypt', 'xsalsa20_decrypt', 'rc4_decrypt', 'blowfish_decrypt',
  'des_decrypt', 'tripledes_decrypt',
  // Modern block cipher decrypt ops (need valid ciphertext+key - proven in tests/blockciphers.test.mjs)
  'twofish_decrypt', 'serpent_decrypt', 'camellia_decrypt', 'cast5_decrypt', 'idea_decrypt',
  'rc5_decrypt', 'rc6_decrypt', 'sm4_decrypt', 'aria_decrypt', 'seed_decrypt',
  // Decrypt / round-trip ops (need valid ciphertext+key - proven in tests/symmetric.test.mjs)
  'kerberos_decrypt', 'chacha20_poly1305_decrypt', 'xchacha20_poly1305_decrypt',
  'aes_siv_decrypt', 'aes_gcm_siv_decrypt', 'aes_key_unwrap',
  'crack_7z_password', 'crack_zip_password', 'crack_pdf_password',
  'set_variable', 'get_variable', 'append_variable', 'clear_variable',
  'sink_stdout', 'sink_file', 'sink_clipboard',
  // These need valid encoded/compressed input - not testable with plain text
  'gzip_decompress', 'deflate_decompress', 'lzstring_decompress', 'rle_decompress',
  'zstd_decompress',
  // Decoders that need specific encoded formats
  'binary_packed_decode', 'decimal_packed_decode',
  // Browser-only (needs DOMParser)
  'xml_to_json',
]);

const customTests = {
  // Malware formats + legacy ciphers (vbe/flask/protobuf/varint/tea)
  'vbe_decode': { input: '#@~^AAAAAA==?aPP^#~@' },
  'vbe_encode': { input: 'MsgBox "Hi"' },
  'flask_session_decode': { input: 'eyJsb2dnZWRfaW4iOmZhbHNlfQ.XDuWxQ.E2Pyb6x3w-NODuflHoGnZOEpbH8' },
  'flask_session_verify': { input: '{"admin":true}', params: { flaskSecret: 'secret', flaskMode: 'forge', flaskSalt: 'cookie-session' } },
  'protobuf_decode': { input: '089601' },
  'varint_encode': { input: '150' },
  'varint_decode': { input: '9601' },
  'tea_encrypt': { input: '0000000000000000', params: { teaKey: '00000000000000000000000000000000', teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  'tea_decrypt': { input: '41ea3a0a94baa940', params: { teaKey: '00000000000000000000000000000000', teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  'xtea_encrypt': { input: '4142434445464748', params: { teaKey: '000102030405060708090a0b0c0d0e0f', teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  'xtea_decrypt': { input: '497df3d072612cb5', params: { teaKey: '000102030405060708090a0b0c0d0e0f', teaRounds: 32, teaEndian: 'big', teaFormat: 'hex' } },
  'xxtea_encrypt': { input: '0102030405060708090a0b0c0d0e0f10', params: { teaKey: '0102030405060708090a0b0c0d0e0f10', teaRounds: 0, teaEndian: 'big', teaFormat: 'hex' } },
  'xxtea_decrypt': { input: 'ac913553155b9b2d8f4feb98e1ae8dc1', params: { teaKey: '0102030405060708090a0b0c0d0e0f10', teaRounds: 0, teaEndian: 'big', teaFormat: 'hex' } },
  'derive_evp_key': { input: 'password', params: { evpSalt: '0102030405060708', evpKeyBits: 256, evpIvBits: 128, evpIterations: 1 } },

  // Query / extract (JSONPath, JSONata/jq, XPath, CSS)
  'jsonpath_query': { input: '{"store":{"book":[{"author":"Nigel Rees"},{"author":"Evelyn Waugh"}]}}', params: { jsonPath: '$.store.book[*].author' } },
  'jq_query': { input: '{"book":[{"price":8.95},{"price":12.99}]}', params: { jqExpr: '$sum(book.price)' } },
  'xpath_query': { input: '<store><book category="fiction"><author>Evelyn Waugh</author></book></store>', params: { xpath: '//book[@category="fiction"]/author' } },
  'css_select': { input: '<div class="post"><a class="link" href="/a">Link A</a></div>', params: { cssSelector: 'div.post a.link', cssExtract: 'text' } },
  'json_keys': { input: '{"a":1,"b":2}', params: {} },
  'json_values': { input: '{"a":1,"b":2}', params: {} },

  // MAC suite (NIST SP 800-185, RFC 8439/4493, GMAC, SipHash) + extra hash digests
  'kmac128': { input: 'authenticate', params: { macKey: '404142434445464748494a4b', customization: '', outputBits: 256 } },
  'kmac256': { input: 'authenticate', params: { macKey: '404142434445464748494a4b', customization: 'ctx', outputBits: 512 } },
  'cshake128': { input: 'data', params: { customization: 'Email Signature', outputBits: 256 } },
  'cshake256': { input: 'data', params: { customization: '', outputBits: 512 } },
  'tuplehash128': { input: 'abc\ndef', params: { customization: '', outputBits: 256 } },
  'tuplehash256': { input: 'abc\ndef', params: { customization: '', outputBits: 512 } },
  'parallelhash128': { input: 'parallel hash input data', params: { blockSize: 8, customization: '', outputBits: 256 } },
  'parallelhash256': { input: 'parallel hash input data', params: { blockSize: 8, customization: '', outputBits: 512 } },
  'poly1305': { input: 'Cryptographic Forum Research Group', params: { polyKey: '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b' } },
  'aes_cmac': { input: '', params: { macKey: '2b7e151628aed2a6abf7158809cf4f3c' } },
  'gmac': { input: 'header', params: { macKey: '11754cd72aec309bf52f7687212e8957', macIv: '3c819d9a9bed087615030b65' } },
  'siphash': { input: 'flood', params: { macKey: '000102030405060708090a0b0c0d0e0f' } },
  'hmac_sha224': { input: 'what do ya want for nothing?', params: { key: 'Jefe' } },
  'hmac_sha384': { input: 'what do ya want for nothing?', params: { key: 'Jefe' } },
  'hmac_sha3_256': { input: 'abc', params: { key: 'secret' } },
  'whirlpool': { input: 'abc' },
  'tiger': { input: 'abc' },
  'tiger2': { input: 'abc' },
  // CRC catalogue + GOST family + Generate All Hashes (crc/misc agent)
  'crc': { input: '123456789', params: { crcPreset: 'CRC-32' } },
  'generate_all_hashes': { input: 'abc' },
  'streebog256': { input: 'The quick brown fox jumps over the lazy dog' },
  'streebog512': { input: 'The quick brown fox jumps over the lazy dog' },
  'gost_magma_encrypt': { input: 'fedcba9876543210', params: { key: 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff' } },
  'gost_magma_decrypt': { input: '4ee901e5c2d8ca3d', params: { key: 'ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff' } },
  'kuznyechik_encrypt': { input: '1122334455667700ffeeddccbbaa9988', params: { key: '8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef' } },
  'kuznyechik_decrypt': { input: '7f679d90bebc24305a468d42b9d4edcd', params: { key: '8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef' } },
  // Date utilities + perms/oid/set/stats (crc/misc agent)
  'date_translate': { input: '2021-06-15T12:30:45.000Z', params: { dateTargetFormat: 'ISO', dateTimezone: 'UTC' } },
  'date_delta': { input: '2021-06-15T12:00:00.000Z', params: { dateDelta: '+1d' } },
  'date_diff': { input: '2021-06-15T12:00:00Z', params: { dateOther: '2021-06-16T14:30:00Z' } },
  'parse_unix_permissions': { input: '0755', params: { permMode: 'auto' } },
  'parse_oid': { input: '1.2.840.113549.1.1.1' },
  'oid_encode': { input: '1.2.840.113549.1.1.1' },
  'oid_decode': { input: '06092A864886F70D010101' },
  'set_ops': { input: 'a\nb\nc', params: { setOperation: 'union', setB: 'b\nc\nd' } },
  'statistics': { input: '1 2 3 4 5', params: { statMode: 'numeric' } },
  // Crypto/binary PRIMITIVE construction kit (hex inputs + named params)
  'gf_mul': { input: '57', params: { operandB: '13', polynomial: '0x11b' } },
  'gf_inverse': { input: '57', params: { polynomial: '0x11b' } },
  'gf_add': { input: 'aa', params: { operandB: 'ff' } },
  'gf_pow': { input: '03', params: { gfExponent: 2, polynomial: '0x11b' } },
  'aes_sbox': { input: '00112233445566778899aabbccddeeff' },
  'aes_inv_sbox': { input: '00112233445566778899aabbccddeeff' },
  'aes_subbytes': { input: '00112233445566778899aabbccddeeff' },
  'aes_inv_subbytes': { input: '00112233445566778899aabbccddeeff' },
  'aes_shiftrows': { input: '00112233445566778899aabbccddeeff' },
  'aes_inv_shiftrows': { input: '00112233445566778899aabbccddeeff' },
  'aes_mixcolumns': { input: '00112233445566778899aabbccddeeff' },
  'aes_inv_mixcolumns': { input: '00112233445566778899aabbccddeeff' },
  'aes_addroundkey': { input: '00112233445566778899aabbccddeeff', params: { roundKey: '000102030405060708090a0b0c0d0e0f' } },
  'aes_key_expansion': { input: '000102030405060708090a0b0c0d0e0f' },
  'aes_round_key': { input: '000102030405060708090a0b0c0d0e0f', params: { roundIndex: 0 } },
  'aes_block_encrypt_from_primitives': { input: '00112233445566778899aabbccddeeff', params: { aesKey: '000102030405060708090a0b0c0d0e0f' } },
  'aes_block_decrypt_from_primitives': { input: '69c4e0d86a7b0430d8cdb78070b4c55a', params: { aesKey: '000102030405060708090a0b0c0d0e0f' } },
  'sub_bytes': { input: '00112233', params: { sboxTable: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff' } },
  'inv_sub_bytes': { input: '00112233', params: { sboxTable: '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff' } },
  'permute_bytes': { input: '00112233', params: { permTable: '3 2 1 0' } },
  'permute_bytes_inverse': { input: '00112233', params: { permTable: '3 2 1 0' } },
  'permute_bits': { input: 'a5', params: { permTable: '7 6 5 4 3 2 1 0' } },
  'permute_bits_inverse': { input: 'a5', params: { permTable: '7 6 5 4 3 2 1 0' } },
  'p_box': { input: '80', params: { permTable: '0 0 1 1' } },
  'xor_blocks': { input: '00112233', params: { operandB: 'a1b2' } },
  'feistel_round': { input: '0011223344556677', params: { roundKey: 'aabbcc', feistelFunc: 'xor' } },
  'feistel_round_inverse': { input: '0011223344556677', params: { roundKey: 'aabbcc', feistelFunc: 'xor' } },
  'split_blocks': { input: '00112233445566778899', params: { splitBlockSize: 4 } },
  'join_blocks': { input: '00112233 44556677 8899' },
  'pad_pkcs7': { input: '00112233', params: { padBlockSize: 16 } },
  'unpad_pkcs7': { input: '001122330c0c0c0c0c0c0c0c0c0c0c0c', params: { padBlockSize: 16 } },
  'pad_iso7816': { input: '00112233', params: { padBlockSize: 16 } },
  'unpad_iso7816': { input: '00112233800000000000000000000000' },
  'pad_zero': { input: '00112233', params: { padBlockSize: 16 } },
  'unpad_zero': { input: '00112233000000000000000000000000' },
  'pad_ansix923': { input: '00112233', params: { padBlockSize: 16 } },
  'unpad_ansix923': { input: '0011223300000000000000000000000c', params: { padBlockSize: 16 } },
  'bit_reverse': { input: '0123456789abcdef' },
  'nibble_swap': { input: '0123456789abcdef' },
  'byte_reverse': { input: '0123456789abcdef' },
  'rotate_bits_left': { input: '0123456789abcdef', params: { rotateAmount: 3, bitWidth: 8 } },
  'rotate_bits_right': { input: '0123456789abcdef', params: { rotateAmount: 3, bitWidth: 8 } },
  'popcount': { input: 'ff00' },
  'parity': { input: '7f' },
  'gray_encode': { input: '00ff' },
  'gray_decode': { input: '0080' },
  'bytes_to_bits': { input: 'ab' },
  'bits_to_bytes': { input: '10101011' },
  'pack_bits': { input: '0 1 2 3 4 5 6 7', params: { bitsPerSymbol: 4 } },
  'unpack_bits': { input: 'a5', params: { bitsPerSymbol: 4 } },
  'interleave': { input: '0011223344556677', params: { interleaveColumns: 4 } },
  'deinterleave': { input: '0011223344556677', params: { interleaveColumns: 4 } },
  'bitwise_concat': { input: 'aa', params: { operandB: 'bbcc' } },
  // Generic parametrized cipher building blocks (SPN / Feistel / ARX / key-schedule / stream)
  'sbox_generate': { input: '', params: { polynomial: '0x11b', affineMatrix: '0x1f', affineConst: '0x63' } },
  'shift_rows': { input: '00112233445566778899aabbccddeeff', params: { stateRows: 4, stateCols: 4, offsets: '0,1,2,3', direction: 'left' } },
  'shift_rows_inverse': { input: '00112233445566778899aabbccddeeff', params: { stateRows: 4, stateCols: 4, offsets: '0,1,2,3', direction: 'left' } },
  'mix_columns': { input: '00112233445566778899aabbccddeeff', params: { matrix: '02,03,01,01', polynomial: '0x11b', stateRows: 4, stateCols: 4 } },
  'mix_columns_inverse': { input: '00112233445566778899aabbccddeeff', params: { matrix: '02,03,01,01', polynomial: '0x11b', stateRows: 4, stateCols: 4 } },
  'linear_layer': { input: '00', params: { bitMatrix: '01000000;00100000;00010000;00001000;00000100;00000010;00000001;10000000' } },
  'linear_layer_inverse': { input: '00', params: { bitMatrix: '01000000;00100000;00010000;00001000;00000100;00000010;00000001;10000000' } },
  'swap_halves': { input: '0011223344556677' },
  'add_mod': { input: '11111111', params: { operandB: '01020304', wordSize: 32, endian: 'big' } },
  'sub_mod': { input: '11111111', params: { operandB: '01020304', wordSize: 32, endian: 'big' } },
  'round_constant': { input: '', params: { rconIndex: 10, polynomial: '0x11b' } },
  'rotate_bytes_left': { input: '09cf4f3c', params: { rotateAmount: 1 } },
  'rotate_bytes_right': { input: '09cf4f3c', params: { rotateAmount: 1 } },
  'lfsr_step': { input: '01', params: { lfsrTaps: '7,5,4,3', lfsrWidth: 8 } },

  // Invisible-Unicode / text steganography (stego)
  'vs_smuggle_encode': { params: { vsBaseChar: '\u{1F60A}' } },
  'vs_smuggle_decode': { input: '\u{1F60A}\u{E0148}\u{E0145}\u{E014C}\u{E014C}\u{E014F}', params: {} },
  'unicode_tags_encode': { input: 'alert(1)', params: {} },
  'unicode_tags_decode': { params: {} },
  'zero_width_encode': { params: { zwCover: 'cover' } },
  'zero_width_decode': { input: '​​​​​​​​‍', params: {} },
  'bidi_trojan_detect': { input: 'a‮b', params: {} },
  'confusables_detect': { input: 'pаypal', params: { confusablesOutput: 'report' } },
  'unicode_stego_detect': { input: 'pаypal', params: {} },
  'caesar': { params: { shift: 3 } },
  'xor': { params: { key: 'AB', keyFormat: 'ascii', outputFormat: 'hex' } },
  'vigenere_encode': { params: { keyStr: 'KEY' } },
  'affine_encode': { params: { a: 5, b: 8 } },
  'affine_decode': { params: { a: 5, b: 8 } },
  'playfair_encode': { params: { keyStr: 'KEY' } },
  'playfair_decode': { input: 'GDKKN', params: { keyStr: 'KEY' } },
  'railfence_encode': { params: { rails: 3 } },
  'railfence_decode': { input: 'HorelollWd', params: { rails: 3 } },
  'beaufort': { params: { keyStr: 'KEY' } },
  'foursquare_encode': { params: { keyStr1: 'EXAMPLE', keyStr2: 'KEYWORD' } },
  'foursquare_decode': { params: { keyStr1: 'EXAMPLE', keyStr2: 'KEYWORD' } },
  'bifid_encode': { params: { keyStr: 'KEY' } },
  'bifid_decode': { params: { keyStr: 'KEY' } },
  'caesar_polish': { params: { shift: 3 } },
  'caesar_german': { params: { shift: 3 } },
  'caesar_french': { params: { shift: 3 } },
  'caesar_spanish': { params: { shift: 3 } },
  'caesar_turkish': { params: { shift: 3 } },
  'caesar_cyrillic': { input: 'Привет', params: { shift: 3 } },
  'caesar_greek': { input: 'Γεια', params: { shift: 3 } },
  'vigenere_polish_encode': { params: { key: 'KEY' } },
  'vigenere_polish_decode': { params: { key: 'KEY' } },
  'vigenere_german_encode': { params: { key: 'KEY' } },
  'vigenere_german_decode': { params: { key: 'KEY' } },
  'vigenere_turkish_encode': { params: { key: 'KEY' } },
  'vigenere_turkish_decode': { params: { key: 'KEY' } },
  'affine_polish_encode': { params: { a: 5, b: 8 } },
  'affine_polish_decode': { params: { a: 5, b: 8 } },
  'ntlmv1': { params: { username: 'user', domain: 'DOMAIN', challenge: '1122334455667788' } },
  'ntlmv2': { params: { username: 'user', domain: 'DOMAIN', serverChallenge: '1122334455667788', clientChallenge: 'aabbccddeeff0011' } },
  'identify_hash': { input: '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW' },
  'phpass_verify': { input: 'secret', params: { hash: '$P$Babcdefghho0000000000000000000000' } },
  'php_bcrypt_hash': { params: { rounds: 5 } },
  'zalgo': { params: { intensity: 5, upwards: true, downwards: true, middle: true } },
  'basex_encode': { params: { alphabet: '0123456789ABCDEF' } },
  'basex_decode': { input: '48656C6C6F', params: { alphabet: '0123456789ABCDEF' } },
  'xor_bitwise': { input: hexInput, params: { input2: 'ff', format: 'hex' } },
  'and_bitwise': { input: hexInput, params: { input2: 'ff', format: 'hex' } },
  'or_bitwise': { input: hexInput, params: { input2: 'ff', format: 'hex' } },
  'not_bitwise': { input: hexInput, params: { format: 'hex' } },
  'bitwise_xor': { input: hexInput, params: { key: 'ff', keyType: 'hex', outputFormat: 'hex' } },
  'bitwise_and': { input: hexInput, params: { key: 'ff', keyType: 'hex', outputFormat: 'hex' } },
  'bitwise_or': { input: hexInput, params: { key: 'ff', keyType: 'hex', outputFormat: 'hex' } },
  'bitwise_not': { input: hexInput, params: { outputFormat: 'hex' } },
  'shift_left': { input: hexInput, params: { shifts: 1, outputFormat: 'hex' } },
  'shift_right': { input: hexInput, params: { shifts: 1, outputFormat: 'hex' } },
  'rotate_left': { input: hexInput, params: { shifts: 1, outputFormat: 'hex' } },
  'rotate_right': { input: hexInput, params: { shifts: 1, outputFormat: 'hex' } },
  'xor_brute_force': { input: hexInput, params: { maxKeyLength: 1, outputFormat: 'hex', minPrintable: 50 } },
  'add_bitwise': { input: hexInput, params: { key: '1', format: 'hex' } },
  'sub_bitwise': { input: hexInput, params: { key: '1', format: 'hex' } },
  'json_validate': { input: jsonInput },
  'json_minify': { input: '{ "key" : "value" }' },
  'json_beautify': { input: jsonInput },
  'json_to_xml': { input: jsonInput },
  'json_to_csv': { input: '[{"a":1,"b":2}]' },
  'csv_to_json': { input: 'name,age\nalice,30' },
  'xml_beautify': { input: '<root><item>test</item></root>' },
  'xml_minify': { input: '<root>\n  <item>test</item>\n</root>' },
  'xml_to_json': { input: '<root><item>test</item></root>' },
  'yaml_to_json': { input: 'key: value' },
  'js_beautify': { input: 'function a(){return 1}', params: { indentSize: 2 } },
  'js_minify': { input: 'function a() {\n  return 1;\n}' },
  'encode_xxd': { params: { bytesPerLine: 16, includeOffset: true, includeAscii: true, uppercase: false, groupSize: 2 } },
  'decode_xxd': { input: '00000000: 4865 6c6c 6f  Hello' },
  'parse_hexdump': { input: '00000000: 4865 6c6c 6f  Hello' },
  'binary_decode': { input: '01001000 01101001' },
  'generate_string': { params: { length: 16, charset: 'alphanumeric' } },
  'find_pattern_offset': { input: 'Aa0Aa1Aa2Aa3', params: { searchString: 'a2A' } },
  'number_to_hex': { input: numberInput, params: { uppercase: false } },
  'number_to_base': { input: numberInput, params: { base: 2 } },
  'base_to_number': { input: '101010', params: { fromBase: 2 } },
  'hkdf_derive': { params: { salt: 'salt', info: 'info', length: 32, hash: 'SHA-256' } },
  'pbkdf2_derive': { params: { salt: 'salt', iterations: 1000, keyLength: 32, hash: 'SHA-256' } },
  'scrypt_derive': { params: { salt: 'salt', N: 1024, r: 8, p: 1, keyLength: 32 } },
  'argon2_derive': { params: { salt: 'saltsalt', iterations: 1, memory: 1024, parallelism: 1, keyLength: 32, variant: 'argon2id' } },
  'bcrypt_hash': { params: { salt: '', rounds: 4 } },
  'scrypt_hash': { params: { salt: 'salt', N: 1024, r: 8, p: 1 } },
  'argon2_hash': { params: { salt: 'saltsalt', iterations: 1, memory: 1024, parallelism: 1 } },
  'kerberos_encrypt': { params: { key: 'mykey', keyType: 'aes256' } },
  'kerberos_decrypt': { params: { key: 'mykey', keyType: 'aes256' } },
  'aes_siv_encrypt': { params: { key: '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff' } },
  'aes_gcm_siv_encrypt': { params: { key: '0100000000000000000000000000000000000000000000000000000000000000' } },
  'aes_key_wrap': { input: '00112233445566778899aabbccddeeff', params: { kek: '000102030405060708090a0b0c0d0e0f' } },
  'rc4_encrypt': { params: { key: 'secret', keyFormat: 'ascii', outputFormat: 'hex' } },
  'blowfish_encrypt': { params: { key: 'secretkey', keyFormat: 'ascii', outputFormat: 'hex' } },
  'des_encrypt': { params: { key: '12345678', keyFormat: 'ascii', outputFormat: 'hex' } },
  'tripledes_encrypt': { params: { key: '123456789012345678901234', keyFormat: 'ascii', outputFormat: 'hex' } },
  // Modern block ciphers (non-AES): all require a 16-byte key; ECB avoids needing an IV
  'twofish_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'serpent_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'camellia_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'cast5_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'idea_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'rc5_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'rc6_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'sm4_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'aria_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'seed_encrypt': { params: { key: 'secretkey1234567', keyFormat: 'ascii', blockMode: 'ECB', outputFormat: 'hex' } },
  'jwt_sign': { input: '{"sub":"1234567890","name":"Test"}', params: { jwtSecret: 'mysecret', jwtAlgorithm: 'HS256' } },
  'jwt_verify': { input: jwtInput, params: { jwtSecret: 'your-256-bit-secret' } },
  'jwt_decode': { input: jwtInput },
  'jwt_attack_none': { input: jwtInput },
  'jwt_attack_alg_confusion': { input: jwtInput, params: { jwtPublicKey: '-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8QuKUpRKfFLfRYC9AIKjbJTWit+CqvjWYzvQwECAwEAAQ==\n-----END PUBLIC KEY-----' } },
  'jwt_attack_kid_injection': { input: jwtInput, params: { jwtSecret: 'secret' } },
  'jwt_attack_jwk_injection': { input: jwtInput, params: { jkuUrl: 'https://attacker.example/jwks.json' } },
  'jwt_crack_secret': { input: jwtInput, params: { jwtWordlist: 'wrong\nyour-256-bit-secret\nother' } },
  'jwt_tamper_claims': { input: jwtInput, params: { jwtClaims: '{"admin":true}' } },
  'jwt_attack_jku_x5u': { input: jwtInput, params: { jkuUrl: 'https://attacker.example/jwks.json' } },
  'jwt_attack_psychic_signature': { input: jwtInput },
  'jwt_attack_crit': { input: jwtInput, params: { jwtSecret: 'secret' } },
  'jwt_attack_duplicate_keys': { input: jwtInput, params: { jwtSecret: 'secret' } },
  'jwt_attack_kid_sql': { input: jwtInput, params: { jwtKnownKey: 'attacker' } },
  'cookie_decode': { input: 'Set-Cookie: session=abc123; Path=/; Domain=example.com; Secure; HttpOnly; SameSite=Strict' },
  'cookie_encode': { input: 'session=abc123', params: { cookiePath: '/', secure: true, httpOnly: true, sameSite: 'Strict', cookieFormat: 'response' } },
  'generate_totp': { input: 'JBSWY3DPEHPK3PXP', params: { period: 30, digits: 6, algorithm: 'SHA-1' } },
  'generate_hotp': { input: 'JBSWY3DPEHPK3PXP', params: { counter: 0, digits: 6, algorithm: 'SHA-1' } },
  'grep': { input: multilineInput, params: { pattern: 'line[23]' } },
  'sed_op': { params: { expression: 's/Hello/Goodbye/g' } },
  'cut_op': { input: 'a:b:c\nd:e:f', params: { delimiter: ':', fields: '1,3' } },
  'tr_op': { params: { from: 'aeiou', to: 'AEIOU' } },
  'wc_op': { input: multilineInput, params: { mode: 'all' } },
  'awk_op': { input: 'a b c\nd e f', params: { expression: '{print $2}' } },
  'fold_op': { params: { width: 5 } },
  'nl_op': { input: multilineInput },
  'colrm_op': { input: multilineInput, params: { startCol: 1, endCol: 3 } },
  'regex_extract': { input: 'email: test@example.com', params: { pattern: '[\\w.]+@[\\w.]+' } },
  'strip_whitespace': { input: '  hello  ', params: { leading: true, trailing: true } },
  'join_lines': { input: multilineInput, params: { separator: ', ' } },
  'prepend_lines': { input: multilineInput, params: { prefix: '> ' } },
  'append_lines': { input: multilineInput, params: { suffix: '.' } },
  'paste_op': { input: 'a\nb\nc', params: { delimiter: ',' } },
  'swap_endianness': { input: '01020304', params: { wordSize: 4 } },
  'hamming_distance': { params: { compare: 'Hello World!' } },
  'diff_strings': { params: { compare: 'Hello Universe' } },
  'find_replace': { params: { find: 'World', replace: 'Earth' } },
  'pad_string': { params: { length: 20, char: '*', position: 'right' } },
  'truncate_string': { params: { length: 5 } },
  'count_occurrences': { params: { search: 'l' } },
  'split_string': { params: { delimiter: ' ' } },
  'substring_op': { params: { start: 0, end: 5 } },
  'repeat_string': { params: { count: 3, separator: '-' } },
  'add_line_numbers': { input: multilineInput },
  'shellcode_format': { input: shellcodeInput, params: { format: 'c_array' } },
  'shellcode_bad_chars': { input: shellcodeInput },
  'shellcode_xor_encode': { input: shellcodeInput, params: { key: '0x41' } },
  'shellcode_nop_sled': { input: '', params: { length: 20, arch: 'x86' } },
  'shellcode_analyze': { input: shellcodeInput },
  'shellcode_alphanum': { input: shellcodeInput },
  'shellcode_strings': { input: shellcodeInput },
  'shellcode_pattern': { input: '', params: { length: 50 } },
  'shellcode_pattern_offset': { input: 'Aa0Aa1Aa2Aa3Aa4Aa5', params: { search: 'a2A' } },
  'xss_encode': { input: '<script>alert(1)</script>', params: { variant: 'all' } },
  'sqli_encode': { input: "' OR 1=1 --", params: { variant: 'all' } },
  'cmdi_encode': { input: 'cat /etc/passwd', params: { variant: 'all' } },
  'parse_http_headers': { input: httpHeaders },
  'parse_cookies': { input: cookieInput },
  'parse_url': { input: urlInput },
  'ssrf_payloads': { input: 'http://169.254.169.254/latest/meta-data/' },
  'reverse_shell': { input: '10.10.10.1', params: { port: '4444' } },
  'csrf_token': { input: '', params: { format: 'hex', length: 32 } },
  'http_basic_auth_encode': { input: 'admin', params: { password: 'password' } },
  'http_basic_auth_decode': { input: 'Basic YWRtaW46cGFzc3dvcmQ=' },
  'domain_fuzz': { input: domainInput, params: { methods: 'all' } },
  'homoglyph_domain': { input: domainInput },
  'parse_email_headers': { input: emailHeaderInput },
  'java_serialized_marker': { input: '' },
  'python_pickle_payload': { input: '', params: { cmd: 'id' } },
  'php_serialized': { input: '{"__class__":"User","props":{"name":"admin","id":1}}' },
  'php_unserialize_parse': { input: 'O:4:"User":2:{s:4:"name";s:5:"admin";s:2:"id";i:1;}' },
  'jndi_log4shell': { input: 'attacker.com', params: { host: 'attacker.com', path: 'a', scheme: 'ldap' } },
  'ldap_injection_encode': { input: 'admin*', params: { variant: 'all' } },
  'nosql_injection': { input: 'username', params: { field: 'username', variant: 'all' } },
  'xinclude_payload': { input: '', params: { host: 'attacker.com', path: '/etc/passwd' } },
  'csp_analyzer': { input: "default-src 'self'; script-src 'self' 'unsafe-inline'" },
  'cors_analyzer': { input: 'Origin: https://evil.com\nAccess-Control-Allow-Origin: https://evil.com\nAccess-Control-Allow-Credentials: true' },
  'from_unix_timestamp': { input: timestampInput, params: { unit: 'seconds' } },
  'to_unix_timestamp': { input: '2023-11-14T22:13:20.000Z', params: { unit: 'seconds' } },
  'from_windows_filetime': { input: '133441000000000000' },
  'to_windows_filetime': { input: '2023-11-14T22:13:20.000Z' },
  'parse_datetime': { input: '2023-11-14T22:13:20.000Z' },
  'calculate_duration': { input: '2023-01-01', params: { endDate: '2023-12-31' } },
  'generate_timestamps': { input: '2023-11-14T22:13:20.000Z' },
  'salsa20_encrypt': { params: { key: '', nonce: '' } },
  'xsalsa20_encrypt': { params: { key: '', nonce: '' } },
  'blake2b': { params: { length: 32 } },
  'blake2s': { params: { length: 32 } },
  'blake3': { params: { length: 32 } },
  'detect_input': { input: 'SGVsbG8gV29ybGQ=', params: { inputFormat: 'auto', verbose: false } },
  'crypto_detect': { input: '$2b$12$R9h/cIPz0gi.URNNX3kh2OPST9/PgBkqquzi.Ss7KIUgO2t0jWMUW', params: { inputFormat: 'auto', verbose: false } },
  'shake128': { params: { outputLength: 32 } },
  'shake256': { params: { outputLength: 64 } },
  'random_bytes': { input: '', params: { length: 16, format: 'hex' } },
  'random_int': { input: '', params: { min: 1, max: 100, count: 5 } },
  'mersenne_twister': { input: '', params: { seed: 42, count: 5 } },
  'lcg': { input: '', params: { seed: 1, count: 5 } },
  'xorshift128': { input: '', params: { seed: 42, count: 5 } },
  'hmac_drbg': { input: 'seed', params: { seed: 'nonce', count: 5 } },
  'fork': { input: multilineInput },
  'merge': { input: multilineInput, params: { delimiter: ',' } },
  'take_chars': { params: { count: 5 } },
  'drop_chars': { params: { count: 5 } },
  'head_lines': { input: multilineInput, params: { n: 2 } },
  'tail_lines': { input: multilineInput, params: { n: 2 } },
  'filter_lines': { input: multilineInput, params: { regex: 'line[12]' } },
  'sort_lines': { input: multilineInput },
  'unique_lines': { input: 'a\nb\na\nc\nb' },
  'rsa_generate': { input: '', params: { keySize: 2048 } },
  'aes_generate': { input: '', params: { keySize: 256 } },
  'hex_decode': { input: hexInput },
  'base64_decode': { input: 'SGVsbG8gV29ybGQ=' },
  'punycode_encode': { input: 'münchen.de' },
  'punycode_decode': { input: 'xn--mnchen-3ya.de' },
  'url_encode_letters': { input: '../../etc/passwd' },
  'url_encode_path_safe': { input: '../../etc/passwd' },
  'binary_to_decimal': { input: '1000001 1000010' },
  'binary_to_hex': { input: '1000001' },
  'hex_to_binary': { input: '41 42' },
  'number_to_encodings': { input: '65 128512', params: { numberBase: 'decimal' } },
  'powershell_encodedcommand_decode': { input: Buffer.from('Write-Host hi', 'utf16le').toString('base64') },
  'powershell_encodedcommand_encode': { input: 'Write-Host hi', params: { pwshPrefix: false } },
  // Key and certificate format tooling (valid PEM/JWK fixtures)
  'pem_to_der': { input: kfEcPub, params: { derOutputFormat: 'hex' } },
  'der_to_pem': { input: 'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEap+U5EXLu44vQRCtnTtXTFIAMjO0H9ZfEStAtL3+fyRkZQa2+iuicK3vxhN1ZddZX6Wuz7XLMR/INssbkIeMkg==', params: { pemLabel: 'PUBLIC KEY' } },
  'jwk_to_pem': { input: '{"kty":"EC","crv":"P-256","x":"ap-U5EXLu44vQRCtnTtXTFIAMjO0H9ZfEStAtL3-fyQ","y":"ZGUGtvoronCt78YTdWXXWV-lrs-1yzEfyDbLG5CHjJI"}' },
  'pem_to_jwk': { input: kfEcPub },
  'x509_parse': { input: kfEcCert },
  'csr_parse': { input: kfCsr },
  'rsa_key_parse': { input: kfRsaPub },
  'ec_key_parse': { input: kfEcPub },
  // Automatic cryptanalysis (real ciphertexts; small restart budget keeps it fast)
  'detect_cipher_type': { input: 'ZIT JXOEA WKGVF YGB PXDHL GCTK ZIT SQMN RGU VIOST ZIT TQKSN WOKR JXOTZSN VQZEITL YKGD QWGCT' },
  'solve_substitution': { input: 'ZIT JXOEA WKGVF YGB PXDHL GCTK ZIT SQMN RGU VIOST ZIT TQKSN WOKR JXOTZSN VQZEITL YKGD QWGCT', params: { saRestarts: 8 } },
  'caesar_bruteforce': { input: 'WKH TXLFN EURZQ IRA MXPSV RYHU WKH ODCB GRJ ZKLOH WKH HDUOB ELUG TXLHWOB ZDWFKHV IURP DERYH' },
  'solve_vigenere': { input: 'SXVRGD LLG VRXEC CK HTOR YYIG LLG WSZ USXVVL LLG MEEDIA RRW KIPKVBWW UCIXH', params: { vigMaxKeyLen: 12 } },
  'auto_solve_cipher': { input: 'WKH TXLFN EURZQ IRA MXPSV RYHU WKH ODCB GRJ ZKLOH WKH HDUOB ELUG TXLHWOB ZDWFKHV IURP DERYH', params: { saRestarts: 8 } },
  // Advanced cryptanalysis (bounded restarts/iterations so the suite stays fast)
  'solve_homophonic': { input: 'HELLOHELLOHELLOHELLOHELLOHELLOHELLOWORLD', params: { hcRestarts: 2, hcIterations: 150 } },
  'detect_transposition_period': { input: 'ZIT JXOEA WKGVF YGB PXDHL GCTK ZIT SQMN RGU VIOST ZIT TQKSN WOKR JXOTZSN', params: { ntMaxPeriod: 12 } },
  'untranspose_grid': { input: 'ATTACKATDAWNWHENTHESUNISLOW', params: { rows: 0, cols: 6, readOrder: 'columns' } },
  'transpose_grid': { input: 'ATTACKATDAWNWHENTHESUNISLOW', params: { rows: 0, cols: 6, readOrder: 'columns' } },
  'keyed_vigenere_kryptos_encrypt': { input: 'ATTACKATDAWN', params: { kvKey: 'PALIMPSEST', kvAlphabet: 'KRYPTOS' } },
  'keyed_vigenere_kryptos_decrypt': { input: 'EMUFPHZLRFAXYUSDJKZLDKRNSHGNFIVJYQTQUXQBQVYUVLLTREVJYQTMKYRDMFD', params: { kvKey: 'PALIMPSEST', kvAlphabet: 'KRYPTOS' } },
  'kryptos_k1': { input: '' },
  'kryptos_k2': { input: '' },
  'substitution_encode': { input: 'Attack at dawn', params: { keyAlphabet: 'ZEBRA' } },
  'substitution_decode': { input: 'Zqqzbh zq rzvf', params: { keyAlphabet: 'ZEBRA' } },
  'char_substitute': { input: 'cab cab', params: { from: 'abc', to: 'xyz' } },
  'char_substitute_inverse': { input: 'zxy zxy', params: { from: 'abc', to: 'xyz' } },
  // Crypto attack / misuse toolkit (real vulnerable inputs)
  'hash_length_extension': { input: 'data', params: { knownHash: '72a53b1af52af31f647fe8d9f4925b1ab34e8513cff6cfa9e0a466c57c612fc2', originalLength: 10, appendData: '&admin=1', hashAlgo: 'sha256', appendFormat: 'text' } },
  'ecb_detect': { input: '00112233445566778899aabbccddeeff' + 'ffeeddccbbaa99887766554433221100' + '00112233445566778899aabbccddeeff', params: { ecbBlockSize: 16 } },
  'cbc_bitflip': { input: ';userid=0;padxxx', params: { desiredText: ';userid=1;padxxx', priorBlock: '00112233445566778899aabbccddeeff', bitflipFormat: 'text' } },
  'padding_oracle_sim': { input: 'padding oracle demo text', params: { oracleKey: '000102030405060708090a0b0c0d0e0f' } },
  'rsa_attacks': { input: '', params: { rsaMode: 'fermat', rsaN: '1000000000000000000000000000156000000000000000000000000005643' } },
  'ecdsa_nonce_reuse': { input: '', params: { ecdsaR: '8140b0ae9b89fc0364fe2b78a32bfd0f71ab515b6b2dd0554cd91f811c49f35e', ecdsaS1: '72ea68bdb3b9ac03c66b7a203b8180280cc37d2847c1f8273936f5505d767649', ecdsaS2: 'cde1e55a66f75bdbb2771ca6602633e18e2b047d42e2aaf5ac96a38cbe3d3eef', ecdsaH1: 'ca0df2c95aa144c1d0ff2ff3c8f967fdc1de9ef0c4120b3726416701b519d619', ecdsaH2: '29c1b289e7522195b362e44f54e05470b69ad20540ab60a18a05e5bf6951f13d', ecdsaCurve: 'P-256' } },
  'xor_keysearch': { input: '1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736', params: { xorFormat: 'hex', xorMaxKeyLen: 40 } },
  'xor_cribdrag': { input: '7900a63e08a146e98e60f9843edb6942db770b', params: { cribText: 'the quick', secondCiphertext: '6c1cb77f1abf0feb9160ff9726c2270dd6790a', xorFormat: 'hex' } },
  // Coreutils text suite
  'sort_lines': { input: '10\n2\n33\n4', params: { sortMode: 'numeric' } },
  'unique_lines': { input: 'a\na\nb\nc\nc', params: { uniqCount: 'true' } },
  'sort_uniq_op': { input: 'b\na\nc\na', params: {} },
  'comm_op': { input: 'apple\nbanana\ncherry', params: { input2: 'banana\ncherry\ndate' } },
  'column_op': { input: 'name age\nalice 30\nbob 5', params: {} },
  'shuf_op': { input: 'one\ntwo\nthree', params: { shufSeed: 7 } },
  'seq_op': { input: '', params: { seqFirst: 1, seqLast: 5 } },
  'fmt_op': { input: 'the quick brown fox jumps over the lazy dog', params: { fmtWidth: 15 } },
  'pr_op': { input: 'a\nb\nc\nd', params: { prColumns: 2, prSep: '|' } },
  'tsort_op': { input: 'a b\nb c\nc d' },
  'split_op': { input: 'l1\nl2\nl3\nl4', params: { splitLines: 2 } },
  'csplit_op': { input: 'intro\n# A\nx\n# B\ny', params: { csplitPattern: '^# ' } },
  'od_op': { input: 'AB', params: { odFormat: 'hex' } },
  'basename_op': { input: '/usr/local/bin' },
  'dirname_op': { input: '/usr/local/bin' },
  'numfmt_to_human': { input: '1048576', params: { numfmtMode: 'iec' } },
  'numfmt_from_human': { input: '1.0M', params: { numfmtMode: 'iec' } },
  'factor_op': { input: '360' },

  // Classical / CTF ciphers + encodings (ctf area) - new, additive
  'chaocipher_encode': { input: 'WELLDONEISBETTERTHANWELLSAID', params: {} },
  'chaocipher_decode': { input: 'OAHQHCNYNXTSZJRRHJBYHQKSOUJY', params: {} },
  'hill3x3_encode': { input: 'ACT', params: { hillKey: 'GYBNQKURP' } },
  'hill3x3_decode': { input: 'POH', params: { hillKey: 'GYBNQKURP' } },
  'hill_known_plaintext': { input: 'PAYMOREXX', params: { hillCribCipher: 'KTKJEFBAK', hillBlockSize: 3 } },
  'fractionated_morse_encode': { input: 'HELLO WORLD', params: { morseKey: 'KEY' } },
  'fractionated_morse_decode': { input: 'KDSYAFNSPNASYH', params: { morseKey: 'KEY' } },
  'morbit_encode': { input: 'HELLO', params: { morbitKey: '372168495' } },
  'morbit_decode': { input: '117743218592656232181', params: { morbitKey: '123456789' } },
  'pollux_encode': { input: 'SOS', params: { polluxKey: '.-x.-x.-x.' } },
  'pollux_decode': { input: '00021112000', params: { polluxKey: '.-x.-x.-x.' } },
  'keyboard_shift': { input: 'hello', params: { fromLayout: 'qwerty', toLayout: 'dvorak' } },
  'keyboard_rowshift_encode': { input: 'SECRET', params: { rowShift: 1 } },
  'keyboard_rowshift_decode': { input: 'DRVTRY', params: { rowShift: 1 } },
  't9_encode': { input: 'HELLO', params: {} },
  't9_decode': { input: '44 33 555 555 666', params: {} },
  'book_cipher_encode': { input: 'CAB', params: { bookIndexForm: 'word' } },
  'book_cipher_decode': { input: '4 24 9', params: { bookIndexForm: 'word' } },
  'vic_encode': { input: 'ATTACKATDAWN', params: {} },
  'vic_decode': { input: '72401 77811 70578 51681 8', params: {} },
  'vic_keygen': { input: '139195', params: { vicKeygroup: '72401', vicPhrase: 'TWASTHENIGHTBEFORECH', vicPersonal: 6 } },
  'base_anything_encode': { input: 'Hello World', params: { baseRadix: 16 } },
  'base_anything_decode': { input: '48656C6C6F20576F726C64', params: { baseRadix: 16 } },
  'base45_encode': { input: 'Hello World', params: {} },
  'base45_decode': { input: '%69 VD92EX0', params: {} },
  'z85_encode': { input: 'Hello World', params: {} },
  'z85_decode': { input: '1nm=QNzY&b1A+]m^', params: {} },
  'brainfuck_encode': { input: 'Hello World', params: {} },
  'ook_encode': { input: 'Hi', params: {} },
  'brainfuck_decode': { input: '++++++++[>++++[>++>+++>+++>+<<<<-]>+>+>->>+[<]<-]>>.>---.+++++++..+++.>>.<-.<.+++.------.--------.>>+.>++.', params: {} },
  'ook_decode': { input: 'Ook. Ook. Ook! Ook.', params: {} },
  'jsfuck_decode': { input: '(![]+[])[+[]]', params: {} },
  'aaencode_decode': { input: 'ﾟωﾟﾉ= /｀ｍ´）ﾉ ~┻━┻ (ﾟДﾟ)', params: {} },
  'jjencode_decode': { input: '$=~[];$={___:++$}', params: {} },
};

let passed = 0, failed = 0, skipped = 0;
const failures = [];

// Post-quantum ops need real key material; generate it so they are exercised, not skipped.
{
  const hexLine = (out, label) => {
    const m = String(out).match(new RegExp(label + ':\\s*([0-9a-f]+)'));
    return m ? m[1] : '';
  };
  const kem = await applyOperation('mlkem_keygen', '', { mlkemLevel: '768' });
  const kemPub = hexLine(kem, 'PublicKey'), kemSec = hexLine(kem, 'SecretKey');
  const enc = await applyOperation('mlkem_encapsulate', kemPub, { mlkemLevel: '768' });
  const kemCt = hexLine(enc, 'CipherText');
  customTests['mlkem_encapsulate'] = { input: kemPub, params: { mlkemLevel: '768' } };
  customTests['mlkem_decapsulate'] = { input: kemCt, params: { pqSecretKey: kemSec, mlkemLevel: '768' } };

  const dsa = await applyOperation('mldsa_keygen', '', { mldsaLevel: '65' });
  const dsaPub = hexLine(dsa, 'PublicKey'), dsaSec = hexLine(dsa, 'SecretKey');
  const dsaSig = (await applyOperation('mldsa_sign', testInput, { pqSecretKey: dsaSec, mldsaLevel: '65' })).trim();
  customTests['mldsa_sign'] = { input: testInput, params: { pqSecretKey: dsaSec, mldsaLevel: '65' } };
  customTests['mldsa_verify'] = { input: testInput, params: { pqSignature: dsaSig, pqPublicKey: dsaPub, mldsaLevel: '65' } };

  const slh = await applyOperation('slhdsa_keygen', '', { slhVariant: 'sha2-128f' });
  const slhPub = hexLine(slh, 'PublicKey'), slhSec = hexLine(slh, 'SecretKey');
  const slhSig = (await applyOperation('slhdsa_sign', testInput, { pqSecretKey: slhSec, slhVariant: 'sha2-128f' })).trim();
  customTests['slhdsa_sign'] = { input: testInput, params: { pqSecretKey: slhSec, slhVariant: 'sha2-128f' } };
  customTests['slhdsa_verify'] = { input: testInput, params: { pqSignature: slhSig, pqPublicKey: slhPub, slhVariant: 'sha2-128f' } };

  const fal = await applyOperation('falcon_keygen', '', { falconVariant: '512' });
  const falPub = hexLine(fal, 'PublicKey'), falSec = hexLine(fal, 'SecretKey');
  const falSig = (await applyOperation('falcon_sign', testInput, { pqSecretKey: falSec, falconVariant: '512' })).trim();
  customTests['falcon_sign'] = { input: testInput, params: { pqSecretKey: falSec, falconVariant: '512' } };
  customTests['falcon_verify'] = { input: testInput, params: { pqSignature: falSig, pqPublicKey: falPub, falconVariant: '512' } };

  // Hybrid KEM (RFC 10024, pq_hybrid): encaps/decaps need real key material.
  const hyb = await applyOperation('hybrid_kem_keygen', '', { hybridSuite: 'X25519MLKEM768' });
  const hybPub = hexLine(hyb, 'PublicKey'), hybSec = hexLine(hyb, 'SecretKey');
  const hybEnc = await applyOperation('hybrid_kem_encapsulate', hybPub, { hybridSuite: 'X25519MLKEM768' });
  const hybCt = hexLine(hybEnc, 'CipherText');
  customTests['hybrid_kem_encapsulate'] = { input: hybPub, params: { hybridSuite: 'X25519MLKEM768' } };
  customTests['hybrid_kem_decapsulate'] = { input: hybCt, params: { pqSecretKey: hybSec, hybridSuite: 'X25519MLKEM768' } };
  customTests['tls_group_parse'] = { input: '000811eb11ec11ed001d', params: {} };
  customTests['cnsa_check'] = { input: 'ML-KEM-1024, X25519MLKEM768, RSA-2048, AES-256', params: {} };

  // Modern elliptic-curve + classic DH (ecc_modern): sign/derive ops need real
  // key material, so generate it here rather than letting them fail.
  const ed25 = await applyOperation('ed25519_keygen', '', {});
  const ed25Priv = hexLine(ed25, 'PrivateKey'), ed25Pub = hexLine(ed25, 'PublicKey');
  const ed25Sig = (await applyOperation('ed25519_sign', testInput, { ed25519PrivateKey: ed25Priv })).trim();
  customTests['ed25519_sign'] = { input: testInput, params: { ed25519PrivateKey: ed25Priv } };
  customTests['ed25519_verify'] = { input: testInput, params: { ecSignature: ed25Sig, ed25519PublicKey: ed25Pub } };

  const ed44 = await applyOperation('ed448_keygen', '', {});
  const ed44Priv = hexLine(ed44, 'PrivateKey'), ed44Pub = hexLine(ed44, 'PublicKey');
  const ed44Sig = (await applyOperation('ed448_sign', testInput, { ed25519PrivateKey: ed44Priv })).trim();
  customTests['ed448_sign'] = { input: testInput, params: { ed25519PrivateKey: ed44Priv } };
  customTests['ed448_verify'] = { input: testInput, params: { ecSignature: ed44Sig, ed25519PublicKey: ed44Pub } };

  const x25a = await applyOperation('x25519_keygen', '', {});
  const x25b = await applyOperation('x25519_keygen', '', {});
  customTests['x25519_derive'] = { input: hexLine(x25a, 'PrivateKey'), params: { peerPublicKey: hexLine(x25b, 'PublicKey') } };

  const x44a = await applyOperation('x448_keygen', '', {});
  const x44b = await applyOperation('x448_keygen', '', {});
  customTests['x448_derive'] = { input: hexLine(x44a, 'PrivateKey'), params: { peerPublicKey: hexLine(x44b, 'PublicKey') } };

  const dhA = await applyOperation('dh_generate', '', { dhGroup: '2048' });
  const dhB = await applyOperation('dh_generate', '', { dhGroup: '2048' });
  const dhP = hexLine(dhA, 'P'), dhG = hexLine(dhA, 'G');
  customTests['dh_derive'] = { input: hexLine(dhA, 'PrivateKey'), params: { peerPublicKey: hexLine(dhB, 'PublicKey'), dhP, dhG } };

  // Signature + RSA scheme variants (signatures): need real key material.
  const rsa = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  const rsaPub = rsa.publicKey, rsaPriv = rsa.privateKey;
  const pssSig = await applyOperation('rsa_pss_sign', testInput, { rsaKey: rsaPriv, sigHash: 'SHA-256', saltLength: 32 });
  customTests['rsa_pss_sign'] = { input: testInput, params: { rsaKey: rsaPriv, sigHash: 'SHA-256', saltLength: 32 } };
  customTests['rsa_pss_verify'] = { input: testInput, params: { rsaSignature: pssSig, rsaKey: rsaPub, sigHash: 'SHA-256', saltLength: 32 } };
  const p1Sig = await applyOperation('rsa_pkcs1v15_sign', testInput, { rsaKey: rsaPriv, sigHash: 'SHA-256' });
  customTests['rsa_pkcs1v15_sign'] = { input: testInput, params: { rsaKey: rsaPriv, sigHash: 'SHA-256' } };
  customTests['rsa_pkcs1v15_verify'] = { input: testInput, params: { rsaSignature: p1Sig, rsaKey: rsaPub, sigHash: 'SHA-256' } };
  const oaepCt = await applyOperation('rsa_oaep_encrypt', testInput, { rsaKey: rsaPub, sigHash: 'SHA-256' });
  customTests['rsa_oaep_encrypt'] = { input: testInput, params: { rsaKey: rsaPub, sigHash: 'SHA-256' } };
  customTests['rsa_oaep_decrypt'] = { input: oaepCt, params: { rsaKey: rsaPriv, sigHash: 'SHA-256' } };
  const p1Ct = await applyOperation('rsa_pkcs1v15_encrypt', testInput, { rsaKey: rsaPub });
  customTests['rsa_pkcs1v15_encrypt'] = { input: testInput, params: { rsaKey: rsaPub } };
  customTests['rsa_pkcs1v15_decrypt'] = { input: p1Ct, params: { rsaKey: rsaPriv } };

  // EdDSA prehash/context variants reuse the pure-EdDSA keygen (identical key derivation).
  const edphSig = await applyOperation('ed25519ph_sign', testInput, { edPrivateKey: ed25Priv });
  customTests['ed25519ph_sign'] = { input: testInput, params: { edPrivateKey: ed25Priv } };
  customTests['ed25519ph_verify'] = { input: testInput, params: { edSignature: edphSig, edPublicKey: ed25Pub } };
  const edctxSig = await applyOperation('ed25519ctx_sign', testInput, { edPrivateKey: ed25Priv, edContext: 'ctx' });
  customTests['ed25519ctx_sign'] = { input: testInput, params: { edPrivateKey: ed25Priv, edContext: 'ctx' } };
  customTests['ed25519ctx_verify'] = { input: testInput, params: { edSignature: edctxSig, edPublicKey: ed25Pub, edContext: 'ctx' } };
  const ed448phSig = await applyOperation('ed448ph_sign', testInput, { edPrivateKey: ed44Priv });
  customTests['ed448ph_sign'] = { input: testInput, params: { edPrivateKey: ed44Priv } };
  customTests['ed448ph_verify'] = { input: testInput, params: { edSignature: ed448phSig, edPublicKey: ed44Pub } };

  // LMS/HSS verify: RFC 8554 Appendix F Test Case 1.
  try {
    const lv = JSON.parse(_readFileSync('./tests/sigVariants.vectors.json', 'utf8')).lms;
    const lmsMsg = Buffer.from(lv.msg1, 'hex').toString('latin1');
    customTests['lms_verify'] = { input: lmsMsg, params: { hbsSignature: lv.sig1, hbsPublicKey: lv.pk1 } };
  } catch { /* vectors file absent: op still runs with default input, returns a string */ }
}

// Executable / malware binary analysis: build spec-correct PE/ELF fixtures (and
// use the real fat Mach-O /bin/ls when present) so the parsers run on real data.
{
  const toHexB = (bytes) => { let s = ''; for (const b of bytes) s += b.toString(16).padStart(2, '0'); return s; };
  const buildPE = (names = ['.text', '.rdata'], marker = null) => {
    const buf = new Uint8Array(0x600); const dv = new DataView(buf.buffer);
    const u8 = (o, v) => dv.setUint8(o, v), u16 = (o, v) => dv.setUint16(o, v, true), u32 = (o, v) => dv.setUint32(o, v, true);
    const u64 = (o, v) => dv.setBigUint64(o, BigInt(v), true);
    const str = (o, s) => { for (let i = 0; i < s.length; i++) buf[o + i] = s.charCodeAt(i); };
    str(0, 'MZ'); u32(0x3c, 0x80); if (marker) str(0x40, marker);
    u32(0x80, 0x00004550);
    u16(0x84, 0x8664); u16(0x86, 2); u32(0x88, 0x5F5E0F00); u16(0x98, 0xF0); u16(0x9a, 0x22);
    const opt = 0x98;
    u16(opt, 0x20b); u8(opt + 2, 14); u32(opt + 16, 0x1000); u64(opt + 24, 0x140000000n);
    u32(opt + 56, 0x3000); u32(opt + 60, 0x200); u16(opt + 68, 3); u16(opt + 70, 0x4160); u32(opt + 108, 16);
    const dirs = opt + 112; u32(dirs + 8, 0x2000); u32(dirs + 12, 40); u32(dirs + 48, 0x2080); u32(dirs + 52, 28);
    const sect = opt + 0xF0;
    const sec = (i, n, c) => { const o = sect + i * 40; str(o, n); u32(o + 8, i ? 0x200 : 0x1000); u32(o + 12, i ? 0x2000 : 0x1000); u32(o + 16, 0x200); u32(o + 20, i ? 0x400 : 0x200); u32(o + 36, c); };
    sec(0, names[0], 0x60000020); sec(1, names[1], 0x40000040);
    u32(0x400, 0x2028); u32(0x40c, 0x2040); u32(0x410, 0x2028);
    u64(0x428, 0x2050n); u64(0x430, 0x2060n); u64(0x438, 0n);
    str(0x440, 'kernel32.dll'); u16(0x450, 0); str(0x452, 'LoadLibraryA'); u16(0x460, 0); str(0x462, 'GetProcAddress');
    u32(0x48c, 2); u32(0x490, 0x4c); u32(0x494, 0x20a0); u32(0x498, 0x4a0);
    str(0x4a0, 'RSDS'); for (let i = 0; i < 16; i++) buf[0x4a4 + i] = i + 1; u32(0x4b4, 7);
    str(0x4b8, 'C:\\Users\\dev\\source\\repos\\Proj\\x64\\Release\\proj.pdb');
    return buf;
  };
  const buildPErich = () => {
    const buf = buildPE(); const dv = new DataView(buf.buffer); const u32 = (o, v) => dv.setUint32(o, v, true);
    const key = 0x12345678 >>> 0; let o = 0x40;
    u32(o, 0x536e6144 ^ key); o += 4; u32(o, key); o += 4; u32(o, key); o += 4; u32(o, key); o += 4;
    u32(o, 0x01045e3f ^ key); o += 4; u32(o, 3 ^ key); o += 4; u32(o, 0x68636952); o += 4; u32(o, key);
    return buf;
  };
  const buildELF = () => {
    const buf = new Uint8Array(0x600); const dv = new DataView(buf.buffer);
    const u16 = (o, v) => dv.setUint16(o, v, true), u32 = (o, v) => dv.setUint32(o, v, true), u64 = (o, v) => dv.setBigUint64(o, BigInt(v), true);
    const str = (o, s) => { for (let i = 0; i < s.length; i++) buf[o + i] = s.charCodeAt(i); };
    buf[0] = 0x7f; str(1, 'ELF'); buf[4] = 2; buf[5] = 1; buf[6] = 1;
    u16(16, 3); u16(18, 0x3e); u32(20, 1); u64(24, 0x80); u64(32, 0x40); u64(40, 0x400);
    u16(52, 64); u16(54, 56); u16(56, 1); u16(58, 64); u16(60, 6); u16(62, 4);
    u32(0x40, 1); u32(0x44, 5); u64(0x60, 0x200); u64(0x68, 0x200);
    str(0x101, 'libc.so.6'); str(0x10b, 'libm.so.6'); str(0x115, 'printf');
    const dyn = (i, t, v) => { u64(0x140 + i * 16, t); u64(0x140 + i * 16 + 8, v); };
    dyn(0, 1, 1); dyn(1, 1, 11); dyn(2, 5, 0x100); dyn(3, 0, 0);
    u32(0x218, 21); buf[0x21c] = 0x12;
    str(0x301, '.text'); str(0x307, '.dynstr'); str(0x30f, '.dynamic'); str(0x318, '.shstrtab'); str(0x322, '.dynsym');
    const sh = (i, n, t, f, a, o2, s, l, e) => { const o = 0x400 + i * 64; u32(o, n); u32(o + 4, t); u64(o + 8, f); u64(o + 16, a); u64(o + 24, o2); u64(o + 32, s); u32(o + 40, l); u64(o + 56, e); };
    sh(1, 1, 1, 6, 0x80, 0x80, 16, 0, 0); sh(2, 7, 3, 2, 0x100, 0x100, 28, 0, 0); sh(3, 15, 6, 3, 0x140, 0x140, 64, 2, 16);
    sh(4, 24, 3, 0, 0, 0x300, 44, 0, 0); sh(5, 34, 11, 2, 0x200, 0x200, 48, 2, 24);
    return buf;
  };
  const peHex = toHexB(buildPE());
  const peMarkerHex = toHexB(buildPE(['.text', '.rdata'], 'MALWARE_MARKER_STRING'));
  customTests['pe_parse'] = { input: peHex, params: {} };
  customTests['imphash'] = { input: peHex, params: {} };
  customTests['rich_header_hash'] = { input: toHexB(buildPErich()), params: {} };
  customTests['binary_capabilities'] = { input: peHex, params: {} };
  customTests['detect_compiler_packer'] = { input: toHexB(buildPE(['UPX0', 'UPX1'], 'UPX!')), params: {} };
  customTests['extract_pdb_path'] = { input: peHex, params: {} };
  customTests['yara_generate'] = { input: peMarkerHex, params: { ruleName: 'suite_rule', maxStrings: 15, minStringLen: 6, includeImports: true, wideStrings: true } };
  customTests['elf_parse'] = { input: toHexB(buildELF()), params: {} };
  try { customTests['macho_parse'] = { input: toHexB(new Uint8Array(_readFileSync('/bin/ls'))), params: {} }; }
  catch { customTests['macho_parse'] = { input: peHex, params: {} }; }
}

// Media steganography: build small synthetic carriers so embed/extract ops are
// exercised with real data instead of plain text (which is not a valid carrier).
{
  try {
    const steg = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');
    const imgCarrier = steg.makeSyntheticImageCarrier(48, 48, 7);
    const ssCarrier = steg.makeSyntheticImageCarrier(96, 96, 11);
    const stego = await applyOperation('steg_embed', imgCarrier, { stegMessage: 'Baysec', stegTechnique: 'lsb' });
    const ssStego = await applyOperation('steg_embed', ssCarrier, { stegMessage: 'Baysec', stegTechnique: 'spread_spectrum', stegPassword: 'ss' });
    customTests['steg_embed'] = { input: imgCarrier, params: { stegMessage: 'Baysec', stegTechnique: 'lsb' } };
    customTests['steg_extract'] = { input: stego, params: { stegTechnique: 'lsb' } };
    customTests['steg_analyze_capacity'] = { input: imgCarrier, params: { stegTechnique: 'dct' } };
    const audioCarrier = steg.makeSyntheticAudioCarrier(4000);
    const aStego = await applyOperation('steg_audio_embed', audioCarrier, { stegMessage: 'Baysec' });
    customTests['steg_audio_embed'] = { input: audioCarrier, params: { stegMessage: 'Baysec' } };
    customTests['steg_audio_extract'] = { input: aStego, params: {} };
    void ssStego;

    // Carrier-agnostic appended-data steg (hex in/out) round-trip.
    const fileCarrierHex = Buffer.from('PK\u0003\u0004 not-a-real-zip header bytes', 'latin1').toString('hex');
    const fileStego = await applyOperation('steg_file_embed', fileCarrierHex, { stegMessage: 'Baysec-appended' });
    customTests['steg_file_embed'] = { input: fileCarrierHex, params: { stegMessage: 'Baysec-appended' } };
    customTests['steg_file_extract'] = { input: fileStego, params: {} };

    // StegSolve/zsteg filter suite (stego_tools): feed SIMG1 carriers.
    const filterCarrier = steg.makeSyntheticImageCarrier(32, 32, 13);
    customTests['plane_filter'] = { input: filterCarrier, params: { planeChannel: 'r', planeIndex: '0', stegImgFmt: 'simg' } };
    customTests['plane_browser'] = { input: filterCarrier, params: { planeChannel: 'r', stegImgFmt: 'simg' } };
    customTests['color_filters'] = { input: filterCarrier, params: { colorFilter: 'invert', stegImgFmt: 'simg' } };
    customTests['xor_mask'] = { input: filterCarrier, params: { xorMaskByte: 'ff', stegImgFmt: 'simg' } };
    customTests['and_mask'] = { input: filterCarrier, params: { andMaskByte: '0f', stegImgFmt: 'simg' } };
    customTests['image_combine'] = { input: filterCarrier, params: { imageB: filterCarrier, combineOp: 'xor', stegImgFmt: 'simg' } };
    customTests['lsb_extract_ordered'] = { input: filterCarrier, params: { lsbBitOrder: 'b1', lsbChannelOrder: 'r', lsbBit: 'msb', lsbScan: 'xy' } };
    customTests['zsteg_brute'] = { input: filterCarrier, params: { zstegMinRun: 6 } };

    // Stego format tooling (stegFormats.js): a hand-built PNG (with a tEXt chunk
    // and 3 trailing bytes) for the chunk/dimension ops, an SWAV1 carrier for the
    // RIFF/DTMF/Morse ops, and SIMG1 carriers for the pixel filters.
    const CRC = (() => { const t = new Uint32Array(256); for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1); t[n] = c >>> 0; } return t; })();
    const crc32f = (b) => { let c = 0xFFFFFFFF; for (let i = 0; i < b.length; i++) c = CRC[(c ^ b[i]) & 0xff] ^ (c >>> 8); return (c ^ 0xFFFFFFFF) >>> 0; };
    const chunk = (type, data) => { const t = [...type].map((c) => c.charCodeAt(0)); const body = Uint8Array.from([...t, ...data]); const crc = crc32f(body); const L = data.length; return [(L >>> 24) & 255, (L >>> 16) & 255, (L >>> 8) & 255, L & 255, ...body, (crc >>> 24) & 255, (crc >>> 16) & 255, (crc >>> 8) & 255, crc & 255]; };
    const ihdr = chunk('IHDR', [0, 0, 0, 32, 0, 0, 0, 16, 8, 2, 0, 0, 0]);
    const text = chunk('tEXt', [...'Comment'].map((c) => c.charCodeAt(0)).concat([0], [...'flag'].map((c) => c.charCodeAt(0))));
    const idat = chunk('IDAT', [0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]);
    const iend = chunk('IEND', []);
    const pngBytes = Uint8Array.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, ...ihdr, ...text, ...idat, ...iend, 0x41, 0x42, 0x43]);
    const pngHex = Buffer.from(pngBytes).toString('hex');
    customTests['chunk_inspect'] = { input: pngHex, params: { bytesFormat: 'hex' } };
    customTests['png_fix_dimensions'] = { input: pngHex, params: { bytesFormat: 'hex', pngMaxDim: 64 } };

    const audioCarrier2 = steg.makeSyntheticAudioCarrier(2000);
    customTests['riff_wav_inspect'] = { input: audioCarrier2, params: {} };
    customTests['dtmf_decode'] = { input: audioCarrier2, params: {} };
    customTests['morse_audio_decode'] = { input: audioCarrier2, params: {} };

    const enhCarrier = steg.makeSyntheticImageCarrier(32, 32, 21);
    customTests['image_enhance'] = { input: enhCarrier, params: { enhance: 'highpass', enhanceAmount: 2 } };
    customTests['ela'] = { input: enhCarrier, params: { elaQuality: 75, elaScale: 15 } };

    const wsStego = await applyOperation('whitespace_stego_encode', 'Baysec', { wsCover: 'line a\nline b' });
    customTests['whitespace_stego_encode'] = { input: 'Baysec', params: { wsCover: 'line a\nline b' } };
    customTests['whitespace_stego_decode'] = { input: wsStego, params: {} };
  } catch (e) { console.log('steg setup failed:', e.message); }
}

// Hash cracking: plant a password present in the bundled common-passwords list
// and prove crack_hash recovers it (auto-detect by length).
{
  // md5("password") = 5f4dcc3b5aa765d61d8327deb882cf99 ; "password" is in the list.
  customTests['crack_hash'] = { input: '5f4dcc3b5aa765d61d8327deb882cf99', params: { wordlistName: 'common-passwords', hashType: 'auto' } };
}

// Forensics / media: feed real byte carriers (hex) + a QR SIMG1 carrier so the
// global suite exercises these ops with valid data instead of plain text.
{
  try {
    const toHexB = (arr) => Buffer.from(arr).toString('hex');
    // minimal JPEG with APP1 EXIF (Make='Baysec')
    const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
    const tiff = [0x49, 0x49, 0x2A, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00,
      0x0F, 0x01, 0x02, 0x00, 0x07, 0x00, 0x00, 0x00, 26, 0x00, 0x00, 0x00,
      0x00, 0x00, 0x00, 0x00, 0x42, 0x61, 0x79, 0x73, 0x65, 0x63, 0x00];
    const payload = [0x45, 0x78, 0x69, 0x66, 0x00, 0x00, ...tiff];
    const jpegHex = toHexB(Uint8Array.from([0xFF, 0xD8, 0xFF, 0xE1, ...u16(payload.length + 2), ...payload, 0xFF, 0xD9]));
    customTests['exif_extract'] = { input: jpegHex, params: {} };
    customTests['exif_remove'] = { input: jpegHex, params: { exifOutputFormat: 'hex' } };

    const qrCarrier = await applyOperation('qr_generate', 'baysec-qr', { qrErrorCorrection: 'M', qrOutput: 'carrier' });
    customTests['qr_generate'] = { input: 'baysec-qr', params: { qrErrorCorrection: 'M', qrOutput: 'carrier' } };
    customTests['qr_parse'] = { input: qrCarrier, params: {} };

    const h1 = await applyOperation('ssdeep', 'The quick brown fox jumps over the lazy dog, repeated. '.repeat(200), {});
    customTests['ssdeep'] = { input: 'The quick brown fox jumps over the lazy dog, repeated. '.repeat(200), params: {} };
    customTests['ssdeep_compare'] = { input: h1, params: { ssdeepOther: h1 } };

    const png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
      0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82];
    const carveHex = toHexB(Uint8Array.from([0, 0, 0, 0, ...png, 0x41, 0x42, 0x43]));
    customTests['carve_files'] = { input: carveHex, params: { carveAction: 'report' } };

    const bpCarrier = await applyOperation('qr_generate', 'bits', { qrOutput: 'carrier' });
    customTests['bit_plane_view'] = { input: bpCarrier, params: { bitChannel: 'r', bitPlane: '0', bitOrder: 'row' } };
    customTests['strings_extract'] = { input: carveHex, params: { stringsMinLen: 2, stringsEncoding: 'ascii' } };
    customTests['forensics_entropy_map'] = { input: carveHex, params: { entropyBlockSize: 16 } };
  } catch (e) { console.log('forensics setup failed:', e.message); }
}

// Networking parsers + TLS/SSH fingerprints: feed valid IP / hex-packet / TLS /
// KEXINIT inputs so the global suite exercises them with real data.
{
  const ja3Hello = '0100005703010000000000000000000000000000000000000000000000000000000000000000000018002f00350005000ac009c00ac013c01400320038001300040100001600000000000a00080006001700180019000b00020100';
  const serverHello = '020000320303000000000000000000000000000000000000000000000000000000000000000000c03000000a002b0002030400330000';
  const kexinit = '14abababababababababababababababab00000024637572766532353531392d7368613235362c656364682d736861322d6e69737470323536000000187273612d736861322d3531322c7373682d656432353531390000003463686163686132302d706f6c7931333035406f70656e7373682e636f6d2c6165733235362d67636d406f70656e7373682e636f6d000000156165733132382d6374722c6165733235362d63747200000025756d61632d36342d65746d406f70656e7373682e636f6d2c686d61632d736861322d3235360000000d686d61632d736861322d353132000000156e6f6e652c7a6c6962406f70656e7373682e636f6d000000046e6f6e6500000000000000000000000000';
  customTests['ipv4_parse'] = { input: '192.168.0.104', params: {} };
  customTests['ipv6_parse'] = { input: '2001:db8::1', params: {} };
  customTests['ip_cidr_parse'] = { input: '192.168.1.0/30', params: { ipRangeOutput: 'expand', ipExpandLimit: 16 } };
  customTests['change_ip_format'] = { input: '192.168.0.1', params: { ipOutputFormat: 'integer', ipInputFormat: 'auto' } };
  customTests['group_ips'] = { input: '10.0.0.1 10.0.1.5 192.168.1.9', params: { groupPrefix: 24 } };
  customTests['parse_uri'] = { input: 'https://user:pw@host.example.com:8443/a/b?x=1&y=two#frag', params: {} };
  customTests['parse_ethernet'] = { input: 'ffffffffffffaabbccddeeff0800', params: {} };
  customTests['parse_ipv4_packet'] = { input: '4500003c1c4640004006b1e6c0a80068c0a80001', params: {} };
  customTests['parse_tcp'] = { input: '04d2005000000001000000005002200000000000', params: {} };
  customTests['parse_udp'] = { input: '04d20035001c0000', params: {} };
  customTests['ja3'] = { input: ja3Hello, params: {} };
  customTests['ja4'] = { input: ja3Hello, params: {} };
  customTests['ja3s'] = { input: serverHello, params: {} };
  customTests['ja4s'] = { input: serverHello, params: {} };
  customTests['hassh'] = { input: kexinit, params: {} };
  customTests['hassh_server'] = { input: kexinit, params: {} };
}

// PGP + archive ops: build real keys and real archive blobs so the global suite
// exercises them with valid data instead of plain text.
{
  try {
    const kp = await applyOperation('pgp_generate_keypair', '', { pgpKeyType: 'ecc', pgpCurve: 'curve25519', pgpName: 'Suite', pgpEmail: 's@baysec.eu' });
    const idx = kp.indexOf('-----BEGIN PGP PRIVATE KEY BLOCK-----');
    const pgpPub = kp.slice(0, idx).trim();
    const pgpPriv = kp.slice(idx).trim();
    const pgpMsg = await applyOperation('pgp_encrypt', testInput, { pgpRecipientKey: pgpPub });
    const pgpSig = await applyOperation('pgp_sign', testInput, { pgpPrivateKey: pgpPriv, pgpSignMode: 'clearsign' });
    customTests['pgp_encrypt'] = { input: testInput, params: { pgpRecipientKey: pgpPub } };
    customTests['pgp_decrypt'] = { input: pgpMsg, params: { pgpPrivateKey: pgpPriv } };
    customTests['pgp_sign'] = { input: testInput, params: { pgpPrivateKey: pgpPriv, pgpSignMode: 'clearsign' } };
    customTests['pgp_verify'] = { input: pgpSig, params: { pgpPublicKey: pgpPub } };
    customTests['pgp_parse_key'] = { input: pgpPub, params: {} };

    const zipHex = await applyOperation('zip_create', testInput, { zipFilename: 'file.txt', archiveFormat: 'hex' });
    customTests['unzip_list'] = { input: zipHex, params: {} };
    customTests['unzip_extract'] = { input: zipHex, params: { zipEntryName: 'file.txt', archiveExtractAs: 'text' } };
    const tarHex = await applyOperation('tar_create', testInput, { tarFilename: 'file.txt', archiveFormat: 'hex' });
    customTests['tar_list'] = { input: tarHex, params: {} };
    customTests['tar_extract'] = { input: tarHex, params: { tarEntryName: 'file.txt', archiveExtractAs: 'text' } };
    const gz = await applyOperation('gzip_compress', testInput, {});
    customTests['gzip_info'] = { input: gz, params: {} };
  } catch (e) { console.log('pgp/archive setup failed:', e.message); }
}

// Steganalysis: supply real SIMG1/SWAV1 carriers so the detectors + spectrogram
// run on actual pixel/sample data instead of plain text.
{
  try {
    const media = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');
    const imgCarrier = media.makeSyntheticImageCarrier(96, 96, 7);
    const audioCarrier = media.makeSyntheticAudioCarrier(8192, 3, 8000);
    customTests['image_dft'] = { input: imgCarrier, params: { saColormap: 'viridis', saOutput: 'carrier' } };
    customTests['chi_square_attack'] = { input: imgCarrier, params: {} };
    customTests['rs_analysis'] = { input: imgCarrier, params: {} };
    customTests['sample_pair'] = { input: imgCarrier, params: {} };
    customTests['stego_detect'] = { input: imgCarrier, params: {} };
    customTests['color_histogram'] = { input: imgCarrier, params: { saOutput: 'csv' } };
    customTests['audio_spectrogram'] = { input: audioCarrier, params: { fftSize: 512, overlap: 0.5, saColormap: 'grayscale', saOutput: 'carrier' } };
    customTests['audio_lsb_chi'] = { input: audioCarrier, params: {} };
  } catch (e) { console.log('steganalysis setup failed:', e.message); }
}

// Decoders that report invalid input as an error (intended behaviour): a
// valid sample must decode, and plain text must be rejected with an error.
customTests['cbor_decode'] = { input: '6b48656c6c6f20576f726c64', params: {}, invalidInput: testInput };
customTests['morse_decode'] = { input: '.... . .-.. .-.. --- / .-- --- .-. .-.. -..', params: {}, invalidInput: testInput };

console.log(`Testing ${operations.length} operations via applyOperation...\n`);

for (const op of operations) {
  if (skipOps.has(op.id)) { skipped++; continue; }

  const config = customTests[op.id] || {};
  const input = config.input !== undefined ? config.input : testInput;
  const params = config.params || {};

  try {
    const result = await applyOperation(op.id, input, params);
    if (result === undefined || result === null) throw new Error('returned undefined/null');
    if (config.invalidInput !== undefined) {
      let rejected = false;
      try { await applyOperation(op.id, config.invalidInput, params); } catch (_) { rejected = true; }
      if (!rejected) throw new Error('invalid input was accepted (expected an error)');
    }
    passed++;
  } catch (err) {
    failed++;
    const msg = (err.message || String(err)).substring(0, 150);
    failures.push({ id: op.id, name: op.name, error: msg });
    console.log(`FAIL  ${op.id} (${op.name}): ${msg}`);
  }
}

console.log(`\n${'='.repeat(60)}`);
console.log(`Results: ${passed} passed, ${failed} failed, ${skipped} skipped (${operations.length} total)`);

if (failures.length > 0) {
  console.log(`\nFailed operations:`);
  for (const f of failures) console.log(`  - ${f.id}: ${f.error}`);
}

await server.close();
process.exit(failures.length > 0 ? 1 : 0);
