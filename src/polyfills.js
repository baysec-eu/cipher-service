// Must be the first import of every entry (page and workers): a few bundled
// libraries read the Node-style global `global`. Provide it as an alias of
// globalThis instead of a build-time define (which also rewrote the word
// "global" inside strings).
if (typeof globalThis.global === 'undefined') globalThis.global = globalThis;
export {};
