// Exact JSON projection of decoder nodes, from the decoder library
// (tree.js projectJson / projectValue: number lexemes kept, {} vs [] kept).
// Falls back to the approximate toPlain form when the library lacks it.

import { toPlain } from './treeModel.js';

const T = import.meta.glob('../../lib/viewers/tree.js');
let lib = null;
export const projectionReady = (T['../../lib/viewers/tree.js'] ? T['../../lib/viewers/tree.js']() : Promise.resolve(null))
  .then((m) => { lib = m && m.projectJson && m.projectValue ? m : null; return !!lib; })
  .catch(() => false);

export const isExact = () => !!lib;
export const ARRAY_TYPES = new Set(['array', 'sequence', 'array of tables', 'list', 'set', 'tuple', 'frozenset', 'items']);

export function jsonText(node, indent = 2) {
  if (lib) return lib.projectJson(node, indent);
  return JSON.stringify(toPlain(node), null, indent);
}

export function jsonValue(node) {
  if (lib) return lib.projectValue(node);
  return toPlain(node);
}

/** Node id for a JSON pointer into jsonValue(root) (exact projection rules). */
export function idFromPointerExact(m, pointer) {
  const segs = String(pointer).split('/').slice(1).map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));
  let id = 0;
  for (const seg of segs) {
    if (seg === '$value') continue;
    const n = m.nodes[id];
    const kids = [];
    for (let c = id + 1; c < m.end[id]; c = m.end[c]) kids.push(c);
    let next = -1;
    if (ARRAY_TYPES.has(n.type)) next = kids[Number(seg)] ?? -1;
    else for (let i = kids.length - 1; i >= 0; i--) if (String(m.nodes[kids[i]].key) === seg) { next = kids[i]; break; }
    if (next < 0) return -1;
    id = next;
  }
  return id;
}
