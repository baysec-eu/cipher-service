// Bundled, curated wordlists shared by every cracking operation in the app
// (crack_hash, crack_zip/7z/pdf, jwt_crack_secret). ONE source of truth so the
// UI select and the crack ops never drift apart or duplicate word data.
//
// Lists are deliberately small, high-signal subsets (trimmed from the usual
// rockyou / SecLists / JWT-secret corpora) so the browser bundle stays sane.
// A user can always paste or upload a full custom wordlist instead.

// ---------------------------------------------------------------------------
// common-passwords: ~500 of the most frequently seen passwords (rockyou-style,
// de-duplicated, ordered roughly by real-world frequency).
// ---------------------------------------------------------------------------
const COMMON_PASSWORDS = [
  '123456', 'password', '12345678', 'qwerty', '123456789', '12345', '1234', '111111',
  '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein',
  '696969', 'shadow', 'master', '666666', 'qwertyuiop', '123321', 'mustang', '1234567890',
  'michael', '654321', 'superman', '1qaz2wsx', '7777777', '121212', '000000', 'qazwsx',
  '123qwe', 'killer', 'trustno1', 'jordan', 'jennifer', 'zxcvbnm', 'asdfgh', 'hunter',
  'buster', 'soccer', 'harley', 'batman', 'andrew', 'tigger', 'sunshine', 'iloveyou',
  'charlie', 'robert', 'thomas', 'hockey', 'ranger', 'daniel', 'starwars', 'klaster',
  '112233', 'george', 'computer', 'michelle', 'jessica', 'pepper', '1111', 'zxcvbn',
  '555555', '11111111', '131313', 'freedom', '777777', 'pass', 'maggie', '159753',
  'aaaaaa', 'ginger', 'princess', 'joshua', 'cheese', 'amanda', 'summer', 'love',
  'ashley', '6969', 'nicole', 'chelsea', 'biteme', 'matthew', 'access', 'yankees',
  '987654321', 'dallas', 'austin', 'thunder', 'taylor', 'matrix', 'william', 'corvette',
  'hello', 'martin', 'heather', 'secret', 'fucker', 'merlin', 'diamond', '1234qwer',
  'gfhjkm', 'hammer', 'silver', '222222', '88888888', 'anthony', 'justin', 'test',
  'bailey', 'q1w2e3r4t5', 'patrick', 'internet', 'scooter', 'orange', '11111', 'golfer',
  'cookie', 'richard', 'samantha', 'bigdog', 'guitar', 'jackson', 'whatever', 'mickey',
  'chicken', 'sparky', 'snoopy', 'maverick', 'phoenix', 'camaro', 'sexy', 'peanut',
  'morgan', 'welcome', 'falcon', 'cowboy', 'ferrari', 'samsung', 'andrea', 'smokey',
  'steelers', 'joseph', 'mercedes', 'dakota', 'arsenal', 'eagles', 'melissa', 'boomer',
  'booboo', 'spider', 'nascar', 'monster', 'tigers', 'yellow', 'xxxxxx', '123123123',
  'gateway', 'marina', 'diablo', 'bulldog', 'qwer1234', 'compaq', 'purple', 'hardcore',
  'banana', 'junior', 'hannah', '123654', 'porsche', 'lakers', 'iceman', 'money',
  'cowboys', '987654', 'london', 'tennis', '999999', 'ncc1701', 'coffee', 'scooby',
  '0000', 'miller', 'boston', 'q1w2e3r4', 'fuckyou', '123abc', 'baseball1', 'tigger1',
  'marlboro', 'gandalf', 'asdf1234', 'test123', 'rangers', 'phantom', 'swimming', 'dolphin',
  'gorgeous', 'bigdaddy', 'bronco', 'penguin', 'spider1', 'rabbit', 'dolphins', 'redsox',
  'zxcvbnm1', '12341234', 'cocacola', 'xbox360', 'wizard', 'eminem', 'maxwell', 'music',
  'rush2112', 'russia', 'scorpion', 'rebecca', 'tester', 'mistress', 'phantom1', 'billybob',
  'biteme1', 'passw0rd', 'startrek', 'q1w2e3', 'hockey1', 'startfinding', 'thx1138', 'jasper',
  'victoria', 'player', 'alexander', 'jordan23', 'eagle1', 'shannon', 'adidas', 'raiders',
  'macintosh', 'love123', 'denise', 'vanessa', 'pokemon', 'gators', 'florida', 'pavilion',
  'amateur', 'badboy', 'bitch', 'boston1', 'panther', 'enter', 'ironman', 'lorraine',
  'blowjob', 'spanky', 'secret1', 'crystal', 'peaches', 'jackie', 'blazer', 'mountain',
  'madison', 'winner', 'gemini', 'apples', 'august', '3333', 'canada', 'blink182',
  'cameron', 'hooters', 'fuck', 'willie', 'passion', 'Password', 'admin', 'administrator',
  'root', 'toor', 'changeme', 'default', 'guest', 'user', 'login', 'pass123', 'password123',
  'passw0rd!', 'p@ssw0rd', 'p@ssword', 'P@ssw0rd', 'Qwerty123', 'Welcome1', 'Welcome123',
  'admin123', 'root123', 'test1234', 'demo', 'temp', 'oracle', 'postgres', 'mysql',
  'cisco', 'ubnt', 'raspberry', 'vagrant', 'jenkins', 'docker', 'nginx', 'apache',
  'tomcat', 'service', 'manager', 'operator', 'support', 'public', 'private', 'secure',
  'server', 'linux', 'ubuntu', 'debian', 'centos', 'windows', 'google', 'facebook',
  'twitter', 'amazon', 'microsoft', 'apple', 'samsung1', 'office', 'office365', 'outlook',
  'exchange', 'vpn', 'wifi', 'network', 'firewall', 'router', 'gateway1', 'switch',
  'letmein1', 'iloveyou1', 'monkey1', 'dragon1', 'master1', 'shadow1', 'qwerty1', 'abcd1234',
  'a1b2c3d4', '1q2w3e4r', '1q2w3e4r5t', 'qazxsw', 'zaq12wsx', 'asdfasdf', 'poiuyt',
  'lovely', 'sweety', 'pretty', 'flower', 'baby', 'angel', 'kitten', 'puppy',
  'summer1', 'winter', 'spring', 'autumn', 'january', 'password!', 'Passw0rd1', 'trustno1!',
];

// ---------------------------------------------------------------------------
// common-jwt-secrets: typical weak HMAC signing secrets (defaults copied from
// tutorials, demo apps, framework samples, CTF challenges).
// ---------------------------------------------------------------------------
const COMMON_JWT_SECRETS = [
  'secret', 'password', '123456', 'changeme', 'admin', 'test', 'key', 'jwt', 'token',
  'your-256-bit-secret', 'your-384-bit-secret', 'your-512-bit-secret', 'your_jwt_secret',
  'secretkey', 'secret_key', 'supersecret', 'super-secret', 'mysecret', 'my-secret',
  'private', 'privatekey', 'default', 'qwerty', 'letmein', 'jwtsecret', 'jwt_secret',
  'jwtSecret', 'JWT_SECRET', 'accesstoken', 'access_token', 'refresh', 'refreshtoken',
  'signingkey', 'signing_key', 'hmac', 'hmackey', 'shhhhh', 'password123', 'secret123',
  'thisisasecret', 'thisismysecret', 'topsecret', 'nosecret', 'defaultsecret', 'app_secret',
  's3cr3t', 's3cret', 'secr3t', 'sup3rs3cr3t', 'secretpassword', 'auth', 'authsecret',
  'api', 'apikey', 'api_key', 'apisecret', 'clientsecret', 'client_secret', 'session',
  'sessionsecret', 'session_secret', 'cookiesecret', 'devsecret', 'dev', 'development',
  'production', 'prod', 'staging', 'local', 'testsecret', 'demo', 'example', 'sample',
  'foo', 'bar', 'baz', 'qwertyuiop', 'abc123', 'root', 'toor', 'master', 'mastersecret',
  'keyboardcat', 'keyboard cat', 'HS256', 'hs256secret', '0', '1', '12345', 'null',
];

// ---------------------------------------------------------------------------
// common-archive-passwords: passwords most often protecting ZIP/7z/RAR/PDF
// files (defaults, shared-file conventions, malware-sample conventions).
// ---------------------------------------------------------------------------
const COMMON_ARCHIVE_PASSWORDS = [
  'password', '123456', 'infected', 'malware', 'virus', 'sample', 'test', 'admin',
  'changeme', 'secret', '1234', '12345', '123456789', 'pass', 'default', 'archive',
  'zip', 'unzip', 'extract', 'files', 'data', 'backup', 'confidential', 'private',
  'documents', 'attachment', 'invoice', 'report', 'scan', 'photos', 'pictures',
  'p@ssw0rd', 'passw0rd', 'qwerty', 'letmein', 'welcome', 'abc123', 'password1',
  'password123', 'admin123', '0000', '1111', '000000', 'picture', 'virus123',
  'infected123', 'malware123', 'cracked', 'warez', 'install', 'setup', 'key', 'license',
  'serial', 'readme', 'important', 'urgent', 'personal', 'secure', 'protected',
  'dummy', 'temp', 'tmp', 'release', 'beta', 'final', 'update', 'patch', 'crack',
  'virussample', 'evil', 'trojan', 'ransomware', 'locked', 'encrypted', 'hidden',
];

export const BUILTIN_WORDLISTS = {
  'common-passwords': COMMON_PASSWORDS,
  'common-jwt-secrets': COMMON_JWT_SECRETS,
  'common-archive-passwords': COMMON_ARCHIVE_PASSWORDS,
};

// Options for a parameterDefinitions select. 'custom' means "use the pasted /
// uploaded wordlist in the companion textarea param".
export const WORDLIST_SELECT_OPTIONS = [
  { value: 'custom', label: 'Custom (paste below)' },
  { value: 'common-passwords', label: `Built-in: common passwords (${COMMON_PASSWORDS.length})` },
  { value: 'common-jwt-secrets', label: `Built-in: common JWT secrets (${COMMON_JWT_SECRETS.length})` },
  { value: 'common-archive-passwords', label: `Built-in: common archive passwords (${COMMON_ARCHIVE_PASSWORDS.length})` },
];

// Return the newline-joined text of a built-in list, or '' if the name is not a
// built-in (i.e. 'custom', empty, or unknown).
export function getBuiltinWordlistText(name) {
  const list = BUILTIN_WORDLISTS[name];
  return Array.isArray(list) ? list.join('\n') : '';
}

/**
 * Resolve a (wordlistName, customText) pair into the newline wordlist text the
 * cracking engines consume.
 *  - name is a built-in key  -> that built-in list (customText is appended when
 *    it also has content, so a user can extend a built-in list).
 *  - name is 'custom'/empty/unknown -> the customText as-is.
 * Always returns a string (possibly empty).
 */
export function resolveWordlist(wordlistName, customText) {
  const custom = customText == null ? '' : String(customText);
  const builtin = getBuiltinWordlistText(wordlistName);
  if (builtin) {
    return custom.trim() ? `${builtin}\n${custom}` : builtin;
  }
  return custom;
}
