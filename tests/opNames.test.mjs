// Every operation has a unique display name (the picker, search and step
// labels show names, so two ops called the same are indistinguishable).

import { createServer } from 'vite';
import { webcrypto } from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = { crypto: webcrypto };

const server = await createServer({ server: { middlewareMode: true, hmr: false, ws: false }, logLevel: 'error' });
const { operations } = await server.ssrLoadModule('./src/lib/index.js');

let pass = 0, fail = 0;
function check(name, cond, extra = '') {
  if (cond) pass++;
  else { fail++; console.log(`FAIL  ${name}${extra ? '  -> ' + String(extra).slice(0, 2000) : ''}`); }
}

try {
  const byName = new Map();
  for (const o of operations) {
    const k = String(o.name || '').trim().toLowerCase();
    if (!byName.has(k)) byName.set(k, []);
    byName.get(k).push(o.id);
  }
  const dups = [...byName].filter(([, ids]) => ids.length > 1).map(([n, ids]) => `${n}: ${ids.join(', ')}`);
  check('no two operations share a display name (case-insensitive)', dups.length === 0, '\n  ' + dups.join('\n  '));
  check('every operation has a name', operations.every((o) => String(o.name || '').trim()), operations.filter((o) => !String(o.name || '').trim()).map((o) => o.id).join(', '));
  const ids = new Map();
  for (const o of operations) ids.set(o.id, (ids.get(o.id) || 0) + 1);
  const dupIds = [...ids].filter(([, n]) => n > 1).map(([id]) => id);
  check('no duplicate op ids', dupIds.length === 0, dupIds.join(', '));
} finally {
  await server.close();
}
console.log(`\nopNames: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
