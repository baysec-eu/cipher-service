// App-integration correctness tests (final wave): crack_hash dictionary attack,
// the bundled wordlist source, the example-recipe presets (load + execute in
// linear and graph), the media-steganography mediaOps path (image + audio +
// appended-data file round-trips), and saved-recipe persistence via
// RecipeStorage. Runs ops exactly as the UI would, through applyOperation.
import { createServer } from 'vite';
import { webcrypto } from 'crypto';
import nodeCrypto from 'crypto';

Object.defineProperty(globalThis, 'crypto', { value: webcrypto, writable: true, configurable: true });
globalThis.window = {
  crypto: webcrypto,
  CompressionStream: globalThis.CompressionStream,
  DecompressionStream: globalThis.DecompressionStream,
};
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.atob = (s) => Buffer.from(s, 'base64').toString('binary');

// Minimal in-memory localStorage polyfill for the RecipeStorage test.
const _store = new Map();
globalThis.localStorage = {
  getItem: (k) => (_store.has(k) ? _store.get(k) : null),
  setItem: (k, v) => { _store.set(k, String(v)); },
  removeItem: (k) => { _store.delete(k); },
};

const server = await createServer({ server: { middlewareMode: true } });
const idx = await server.ssrLoadModule('./src/lib/index.js');
const recipesMod = await server.ssrLoadModule('./src/lib/recipes.js');
const wordlistsMod = await server.ssrLoadModule('./src/lib/passwordCracking/wordlists.js');
const stegMod = await server.ssrLoadModule('./src/lib/steganography/mediaOps.js');

const { applyOperation, operations, chainOperations } = idx;
const {
  PRESETS, getAvailablePresets, presetToRecipe, recipeToGraph, flattenRecipe,
  RecipeStorage, validateRecipeSteps,
} = recipesMod;
const { resolveWordlist, BUILTIN_WORDLISTS, getBuiltinWordlistText } = wordlistsMod;

const opsIndex = new Map(operations.map((o) => [o.id, o]));
const opIdSet = new Set(operations.map((o) => o.id));

let pass = 0, fail = 0;
const failures = [];
function ok(name, cond, detail = '') {
  if (cond) { pass++; } else { fail++; failures.push(name); console.log(`FAIL  ${name}${detail ? ' - ' + detail : ''}`); }
}

const md5 = (s) => nodeCrypto.createHash('md5').update(s).digest('hex');
const sha1 = (s) => nodeCrypto.createHash('sha1').update(s).digest('hex');
const sha256 = (s) => nodeCrypto.createHash('sha256').update(s).digest('hex');

// ---------------------------------------------------------------------------
// 1) crack_hash: finds a planted password across algorithms + rules
// ---------------------------------------------------------------------------
{
  // "password" is in common-passwords; auto-detect md5 by length.
  const r1 = await applyOperation('crack_hash', md5('password'), { wordlistName: 'common-passwords', hashType: 'auto' });
  ok('crack_hash finds md5 planted password (auto)', /Password found/.test(r1) && /Password: password/.test(r1), r1);

  // sha1 explicit type, custom wordlist.
  const r2 = await applyOperation('crack_hash', sha1('dragon'), { wordlistName: 'custom', wordlist: 'nope\ndragon\nother', hashType: 'sha1' });
  ok('crack_hash finds sha1 with custom wordlist', /Password: dragon/.test(r2), r2);

  // sha256 auto.
  const r3 = await applyOperation('crack_hash', sha256('letmein'), { wordlistName: 'common-passwords', hashType: 'auto' });
  ok('crack_hash finds sha256 planted password (auto)', /Password: letmein/.test(r3), r3);

  // Not found returns a clean string (no throw).
  const r4 = await applyOperation('crack_hash', md5('this-is-not-in-any-list-zzz'), { wordlistName: 'common-passwords', hashType: 'auto' });
  ok('crack_hash reports not found cleanly', /not found/i.test(r4), r4);

  // Rules: wordlist has "Password", rule "l" lowercases to match md5("password").
  const r5 = await applyOperation('crack_hash', md5('password'), { wordlistName: 'custom', wordlist: 'Password', hashType: 'md5', rules: 'l' });
  ok('crack_hash applies mangling rules', /Password: password/.test(r5), r5);
}

// ---------------------------------------------------------------------------
// 2) bundled wordlists: single source, resolve semantics
// ---------------------------------------------------------------------------
{
  ok('wordlists expose the 3 built-in lists', ['common-passwords', 'common-jwt-secrets', 'common-archive-passwords'].every((k) => Array.isArray(BUILTIN_WORDLISTS[k]) && BUILTIN_WORDLISTS[k].length > 0));
  ok('resolveWordlist custom returns the custom text', resolveWordlist('custom', 'a\nb') === 'a\nb');
  ok('resolveWordlist built-in returns list text', resolveWordlist('common-passwords', '') === getBuiltinWordlistText('common-passwords'));
  ok('resolveWordlist built-in + custom appends', resolveWordlist('common-jwt-secrets', 'extra').endsWith('\nextra'));
  // Archive + jwt crack ops use the same source.
  const jwtR = await applyOperation('jwt_crack_secret', 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkJheXNlYyBEZW1vIiwicm9sZSI6InVzZXIiLCJpYXQiOjE3MDAwMDAwMDB9.fXBNBHPIZ8YFloCBxY0Kmg-7EJG76c7ZLinKBekyWLk', { jwtWordlistName: 'common-jwt-secrets' });
  ok('jwt_crack_secret uses built-in jwt list and cracks "secret"', /Secret: secret/.test(jwtR), jwtR);
}

// ---------------------------------------------------------------------------
// 3) presets: every available preset loads, validates, executes, and (if no
//    forEach) converts to a graph.
// ---------------------------------------------------------------------------
{
  const avail = getAvailablePresets(opIdSet);
  ok('at least 10 presets available', avail.length >= 10, `got ${avail.length}`);
  const peHex = '4d5a90000300000004000000ffff0000b800000000000000400000000000000000000000000000000000000000000000000000000000000000000000800000000e1fba0e00b409cd21b8014ccd21546869732070726f6772616d2063616e6e6f742062652072756e20696e20444f53206d6f64652e0d0d0a2440';
  for (const p of avail) {
    const steps = presetToRecipe(p, opsIndex);
    ok(`preset "${p.id}" validates`, validateRecipeSteps(steps).valid);
    const input = p.id === 'binary-triage' ? peHex : p.sample;
    try {
      const out = await chainOperations(input, steps);
      ok(`preset "${p.id}" executes to a string`, typeof out === 'string' && out.length >= 0);
    } catch (e) {
      ok(`preset "${p.id}" executes to a string`, false, e.message);
    }
    try { recipeToGraph(steps, opsIndex); ok(`preset "${p.id}" converts to graph`, true); }
    catch (e) { ok(`preset "${p.id}" converts to graph`, false, e.message); }
  }

  // Spot-check a couple of concrete outputs.
  const aes = PRESETS.find((p) => p.id === 'aes-from-primitives');
  const aesOut = await chainOperations(aes.sample, presetToRecipe(aes, opsIndex));
  ok('AES-from-primitives preset matches FIPS-197 C.1 KAT', aesOut.trim() === '69c4e0d86a7b0430d8cdb78070b4c55a', aesOut);

  const loop = PRESETS.find((p) => p.id === 'loop-rounds');
  const loopSteps = presetToRecipe(loop, opsIndex);
  const loopOut = await chainOperations('Baysec', loopSteps);
  // base64 three times unrolled == the loop output.
  const flat = flattenRecipe(loopSteps);
  const flatOut = await chainOperations('Baysec', flat);
  ok('loop preset == its unrolled chain', loopOut === flatOut, `${loopOut} vs ${flatOut}`);
  ok('loop preset flattens to 3 base64 steps', flat.length === 3 && flat.every((s) => s.id === 'base64_encode'));
}

// ---------------------------------------------------------------------------
// 4) steganography mediaOps path: image + audio + appended-data round-trips
// ---------------------------------------------------------------------------
{
  const msg = 'Baysec steg round-trip - unicode: zażółć 123';

  // Image: synthetic SIMG1 carrier (what the canvas produces in the browser).
  const imgCarrier = stegMod.makeSyntheticImageCarrier(64, 64, 42);
  for (const tech of ['lsb', 'lsb_enhanced']) {
    const stego = await applyOperation('steg_embed', imgCarrier, { stegMessage: msg, stegTechnique: tech });
    const back = await applyOperation('steg_extract', stego, { stegTechnique: tech });
    ok(`image steg round-trip (${tech})`, back === msg, `${back}`);
  }

  // Spread spectrum (non-blind): extraction needs the original carrier.
  const ssCarrier = stegMod.makeSyntheticImageCarrier(96, 96, 7);
  const ssStego = await applyOperation('steg_embed', ssCarrier, { stegMessage: 'ss-secret', stegTechnique: 'spread_spectrum', stegPassword: 'pw' });
  const ssBack = await applyOperation('steg_extract', ssStego, { stegTechnique: 'spread_spectrum', stegPassword: 'pw', stegOriginal: ssCarrier });
  ok('image steg round-trip (spread_spectrum, with original)', ssBack === 'ss-secret', ssBack);

  // Audio: synthetic WAV carrier.
  const audioCarrier = stegMod.makeSyntheticAudioCarrier(8000);
  const aStego = await applyOperation('steg_audio_embed', audioCarrier, { stegMessage: msg });
  const aBack = await applyOperation('steg_audio_extract', aStego, {});
  ok('audio steg round-trip (WAV LSB)', aBack === msg, aBack);

  // Appended-data: carrier-agnostic file path (hex in/out).
  const fileHex = Buffer.from('%PDF-1.4 fake pdf body bytes here', 'latin1').toString('hex');
  const fStego = await applyOperation('steg_file_embed', fileHex, { stegMessage: msg });
  ok('appended-data preserves the original carrier prefix', fStego.startsWith(fileHex));
  const fBack = await applyOperation('steg_file_extract', fStego, {});
  ok('appended-data file round-trip', fBack === msg, fBack);

  // Extracting from a carrier with no payload fails cleanly (no silent garbage).
  let threw = false;
  try { await applyOperation('steg_file_extract', fileHex, {}); } catch { threw = true; }
  ok('appended-data extract rejects a carrier with no payload', threw);

  // ----- FILE-as-secret payload (the "hide another file" path) -----
  // Mirrors the MediaSteganography container: STGF1: + base64(metaLen + meta + bytes).
  const PFX = 'STGF1:';
  const b2b64 = (b) => { let x = ''; for (let i = 0; i < b.length; i += 0x8000) x += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return globalThis.btoa(x); };
  const b642b = (q) => { const bin = globalThis.atob(q); const o = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; };
  const te = new TextEncoder(), td = new TextDecoder();
  const buildFile = (name, bytes) => { const meta = te.encode(JSON.stringify({ name, mime: 'application/octet-stream' })); const c = new Uint8Array(2 + meta.length + bytes.length); c[0] = meta.length & 0xff; c[1] = (meta.length >> 8) & 0xff; c.set(meta, 2); c.set(bytes, 2 + meta.length); return PFX + b2b64(c); };
  const parseFile = (str) => { if (!str.startsWith(PFX)) return null; const c = b642b(str.slice(PFX.length)); const ml = c[0] | (c[1] << 8); const m = JSON.parse(td.decode(c.subarray(2, 2 + ml))); return { name: m.name, bytes: c.slice(2 + ml) }; };
  // Binary secret with every byte value (0..255) so byte-safety is proven.
  const secretBytes = new Uint8Array(600); for (let i = 0; i < secretBytes.length; i++) secretBytes[i] = (i * 37 + 13) & 0xff;
  const bytesEq = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);
  const payload = buildFile('evil.exe', secretBytes);

  const imgCarrier2 = stegMod.makeSyntheticImageCarrier(96, 96, 99);
  const imgStego = await applyOperation('steg_embed', imgCarrier2, { stegMessage: payload, stegTechnique: 'lsb' });
  const imgOut = parseFile(await applyOperation('steg_extract', imgStego, { stegTechnique: 'lsb' }));
  ok('image carries a FILE secret byte-identically', imgOut && imgOut.name === 'evil.exe' && bytesEq(imgOut.bytes, secretBytes));

  const audCarrier2 = stegMod.makeSyntheticAudioCarrier(20000);
  const audStego = await applyOperation('steg_audio_embed', audCarrier2, { stegMessage: payload });
  const audOut = parseFile(await applyOperation('steg_audio_extract', audStego, {}));
  ok('audio carries a FILE secret byte-identically', audOut && bytesEq(audOut.bytes, secretBytes));

  const fileStego2 = await applyOperation('steg_file_embed', Buffer.from('%PDF-1.7 body', 'latin1').toString('hex'), { stegMessage: payload });
  const fileOut = parseFile(await applyOperation('steg_file_extract', fileStego2, {}));
  ok('appended-data carries a FILE secret byte-identically', fileOut && bytesEq(fileOut.bytes, secretBytes));
}

// ---------------------------------------------------------------------------
// 5) saved-recipe persistence (RecipeStorage) incl. loops + malformed guard
// ---------------------------------------------------------------------------
{
  const st = new RecipeStorage();
  const recipeWithLoop = [
    { id: 'base64_encode', params: {} },
    { kind: 'loop', mode: 'repeat', times: 2, steps: [{ id: 'hex_encode', params: {} }] },
  ];
  st.saveNamedRecipe('my recipe', recipeWithLoop);
  let list = st.listSavedRecipes();
  ok('saved recipe persists', list.length === 1 && list[0].name === 'my recipe');
  ok('saved recipe keeps loop structure', list[0].steps.some((s) => s.kind === 'loop'));

  st.renameNamedRecipe('my recipe', 'renamed');
  ok('rename works', st.listSavedRecipes()[0].name === 'renamed');

  // Malformed entries in storage are skipped, never crash.
  _store.set('encoder-recipes', JSON.stringify({ recipes: [{ nope: true }, { name: 'good', steps: [{ id: 'base64_encode' }] }] }));
  const safe = st.listSavedRecipes();
  ok('malformed saved entries are skipped', safe.length === 1 && safe[0].name === 'good');

  st.deleteNamedRecipe('good');
  ok('delete works', st.listSavedRecipes().length === 0);

  // Corrupt JSON -> empty, no throw.
  _store.set('encoder-recipes', '{not json');
  ok('corrupt storage JSON yields empty list', st.listSavedRecipes().length === 0);
}

console.log(`\n${'='.repeat(50)}`);
console.log(`Integration: ${pass} passed, ${fail} failed`);
if (failures.length) console.log('Failed: ' + failures.join(', '));
await server.close();
process.exit(fail ? 1 : 0);
