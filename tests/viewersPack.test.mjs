// Structured data viewer pack (src/lib/viewers/). Run: node tests/viewersPack.test.mjs
// Test cases live in tests/viewersPack/*.mjs (one part per area); each part exports
// `run(t)` where t = { ok(name, cond, detail), eq(name, got, want), has(name, text, needle) }.
// Expected values come from reference tools (Python stdlib / packages, openssl,
// ssh-keygen, gpg, java, ruby), recorded when the fixtures were built.
import { webcrypto } from 'crypto';
import { existsSync } from 'fs';
import { fileURLToPath, pathToFileURL } from 'url';
import { dirname, join } from 'path';
if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
if (!globalThis.btoa) globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
if (!globalThis.atob) globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

const here = dirname(fileURLToPath(import.meta.url));
const PARTS = ['core', 'corpus', 'confusers', 'qaCore', 'serialized', 'windowsAuth', 'pki', 'sshPgp', 'tokens', 'binFormats'];

let pass = 0, fail = 0;
const t = {
  ok(name, cond, detail = '') {
    if (cond) pass++;
    else { fail++; console.log(`FAIL  ${name}${detail ? '  ' + detail : ''}`); }
  },
  eq(name, got, want) {
    const same = typeof want === 'object' ? JSON.stringify(got) === JSON.stringify(want) : got === want;
    t.ok(name, same, same ? '' : `\n   want=${JSON.stringify(want)}\n   got =${JSON.stringify(got)}`);
  },
  has(name, text, needle) {
    const s = String(text);
    const okk = needle instanceof RegExp ? needle.test(s) : s.includes(needle);
    t.ok(name, okk, okk ? '' : `\n   missing ${needle} in:\n${s.split('\n').slice(0, 40).join('\n')}`);
  },
};

for (const p of PARTS) {
  const f = join(here, 'viewersPack', p + '.mjs');
  if (!existsSync(f)) continue;
  const before = fail;
  try {
    const mod = await import(pathToFileURL(f).href);
    await mod.run(t);
  } catch (e) {
    fail++;
    console.log(`FAIL  part ${p} threw: ${e && e.stack ? e.stack : e}`);
  }
  console.log(`  part ${p}: ${fail === before ? 'ok' : (fail - before) + ' failed'}`);
}

console.log(`viewersPack.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
