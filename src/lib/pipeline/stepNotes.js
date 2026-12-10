// Step notes: non-error remarks an operation attaches to its step result
// ("OAEP: SHA-256 failed, SHA-1 used", "input read as hex ..."). They never
// change the output; the run result carries them per step (r.steps[i].notes,
// and r.notes with the step path) and the UI shows them on the step / node.
//
// An op calls stepNote(text) while it runs; the pipeline collects the notes of
// the operation in flight (one run at a time per worker / Graph node).
let sink = null;

export function stepNote(text) {
  if (sink && text) sink.push(String(text));
}

export async function withStepNotes(list, fn) {
  const prev = sink;
  sink = list;
  try { return await fn(); } finally { sink = prev; }
}
