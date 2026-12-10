// Browser / worker asset URL for the vendored Capstone WebAssembly binary.
// Vite rewrites the `?url` import into the hashed static-asset path at build
// time, so the engine fetches the .wasm from the same origin, offline, exactly
// like the language packs. This file is imported only on the browser code path
// in engine.js; Node (tests, CLI) reads the .wasm straight from disk and never
// loads this module.
import url from './capstone.wasm?url';
export default url;
