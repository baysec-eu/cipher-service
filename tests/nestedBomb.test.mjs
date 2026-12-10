// Nested archive accounting: compressed members (gzip / xz / zstd), 7z headers and overlapping ZIP entries.
import fs from 'fs';
import path from 'path';
import { nestedExpansion } from '../src/components/binary/lib/core.js';
import { openArchive } from '../src/components/binary/lib/archive.js';

const N = process.env.FILES_VIEW_NEST || '/private/tmp/claude-501/-Users-krystian-Projects-vulnripper-final-platform/21698b6c-a710-4996-baab-3537af64a435/scratchpad/qa/files-view3/fx/nest';
let pass = 0, fail = 0;
const ok = (name, cond, detail = '') => { if (cond) { pass++; console.log(`PASS  ${name}`); } else { fail++; console.log(`FAIL  ${name}${detail ? `  ${detail}` : ''}`); } };
const run = (f) => { const b = new Uint8Array(fs.readFileSync(path.join(N, f))); return nestedExpansion(b, openArchive(b, 'zip', f)); };

if (!fs.existsSync(N)) console.log(`SKIP  fixtures not found at ${N}`);
else {
  const t = run('tgz-in-zip.zip');
  ok('tgz-in-zip: gzip members counted by declared size (~500 MB)', t.total >= 500e6 && t.archives === 10, JSON.stringify(t));
  const s = run('7z-in-zip.zip');
  ok('7z-in-zip: 7z unpacked sizes from the header (~500 MB)', s.total >= 500e6, JSON.stringify(s));
  const o = run('overlap.zip');
  ok('overlap.zip: 200 entries share one local header', o.sharedEntries === 200 && o.sharedGroups === 1, JSON.stringify(o));
  ok('overlap.zip: expansion counted per central entry (>9 GB)', o.total > 9e9, JSON.stringify(o));
  const m = run('many-small.zip');
  ok('many-small: archive count reported', m.archives >= 1000, JSON.stringify(m));
  const t0 = Date.now();
  for (const f of fs.readdirSync(N)) run(f);
  ok('all fx/nest accounted within 2 s', Date.now() - t0 < 2000, `${Date.now() - t0} ms`);
}
console.log(`nestedBomb.test.mjs: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
