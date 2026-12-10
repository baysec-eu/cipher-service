// Shared run-time state between the page and the (lazily loaded) catalogue:
// the recipe executor (execution.js installs the worker runner) and the text
// the user typed (Graph nodes fed exactly that value read typed input).
export const runtime = { executor: null, typedInput: undefined };
export function setExecutor(fn) { runtime.executor = fn; }
export function setTypedInput(v) { runtime.typedInput = v; }
