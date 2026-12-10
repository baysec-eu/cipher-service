// The page's operation metadata (src/lib/opCatalog.js) matches the catalogue.
import { spawnSync } from 'child_process';
import { fileURLToPath } from 'url';
import path from 'path';
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const r = spawnSync(process.execPath, [path.join(ROOT, 'scripts/gen-op-catalog.mjs'), '--check'], { cwd: ROOT, encoding: 'utf8' });
const ok = r.status === 0;
console.log(`${ok ? 'PASS' : 'FAIL'}  opCatalog.js matches src/lib/index.js operations${ok ? '' : '  ' + (r.stdout + r.stderr).trim()}`);
console.log(`\nopCatalog.test.mjs: ${ok ? 1 : 0} passed, ${ok ? 0 : 1} failed`);
process.exit(ok ? 0 : 1);
