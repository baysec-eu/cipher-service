import { sha1 } from '@noble/hashes/legacy.js';

// MySQL 4.1+ PASSWORD() hash: '*' + UPPER(HEX(SHA1(SHA1(password))))
// Reference: MySQL PASSWORD('password') = *2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19
export function hashMysql(password) {
  if (password === undefined || password === null || password === '') return '';

  const pwBytes = new TextEncoder().encode(typeof password === 'string' ? password : String(password));
  const digest = sha1(sha1(pwBytes));

  const hex = Array.from(digest)
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();

  return '*' + hex;
}
