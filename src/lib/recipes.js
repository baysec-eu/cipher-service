import { isBytesParam, bytesParamToDataUrl } from './paramBytes.js';
// Recipe Management - Save/Load recipes to/from local disk and handle uploads
// Supports .json recipe files for sharing and reuse

import aesPrimitivesRecipe from './primitives/aesFromPrimitives.recipe.json';
import { makeLoopNode, isLoopNode, layoutNodes } from './graphModel.js';
import { normalizeParamValue, findSecrets } from './paramSchema.js';

export class RecipeManager {
  constructor() {
    this.recipes = new Map();
  }

  // === RECIPE FILE FORMAT ===
  createRecipeFile(name, description, steps, metadata = {}) {
    return {
      format: "encoder-recipe",
      version: "1.0.0",
      metadata: {
        name: name,
        description: description,
        author: metadata.author || "Unknown",
        created: new Date().toISOString(),
        tags: metadata.tags || [],
        category: metadata.category || "general",
        ...metadata
      },
      operations: steps.map(step => ({
        operation: step.id,
        name: step.name,
        type: step.type,
        category: step.category,
        parameters: step.params || {}
      })),
      validation: {
        stepCount: steps.length,
        hasParameters: steps.some(step => step.params && Object.keys(step.params).length > 0)
      }
    };
  }

  // === SAVE TO LOCAL DISK (Browser Download) ===
  downloadRecipe(name, description, steps, filename = null) {
    const recipe = this.createRecipeFile(name, description, steps);
    const jsonString = JSON.stringify(recipe, null, 2);
    
    // Create blob and download
    const blob = new Blob([jsonString], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    
    const a = document.createElement('a');
    a.href = url;
    a.download = filename || `${name.replace(/[^a-zA-Z0-9]/g, '_')}.recipe.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    
    return {
      success: true,
      filename: a.download,
      size: blob.size,
      recipe: recipe
    };
  }

  // === LOAD FROM FILE (Browser Upload) ===
  async loadRecipeFromFile(file) {
    return new Promise((resolve, reject) => {
      if (!file) {
        reject(new Error('No file provided'));
        return;
      }

      // Validate file extension
      if (!file.name.endsWith('.json') && !file.name.endsWith('.recipe.json')) {
        reject(new Error('Invalid file type. Expected .json or .recipe.json'));
        return;
      }

      const reader = new FileReader();
      reader.onload = (e) => {
        try {
          const content = e.target.result;
          const recipe = JSON.parse(content);
          
          // Validate recipe format
          const validation = this.validateRecipeFile(recipe);
          if (!validation.valid) {
            reject(new Error(`Invalid recipe file: ${validation.error}`));
            return;
          }

          // Convert to internal format
          const steps = recipe.operations.map(op => ({
            id: op.operation,
            name: op.name,
            type: op.type,
            category: op.category,
            params: op.parameters || {}
          }));

          resolve({
            success: true,
            recipe: {
              metadata: recipe.metadata,
              steps: steps,
              validation: recipe.validation
            },
            filename: file.name,
            size: file.size
          });
        } catch (error) {
          reject(new Error(`Failed to parse recipe file: ${error.message}`));
        }
      };
      
      reader.onerror = () => {
        reject(new Error('Failed to read file'));
      };
      
      reader.readAsText(file);
    });
  }

  // === VALIDATE RECIPE FILE ===
  validateRecipeFile(recipe) {
    try {
      // Check required fields
      if (!recipe.format || recipe.format !== 'encoder-recipe') {
        return { valid: false, error: 'Invalid or missing format field' };
      }

      if (!recipe.version) {
        return { valid: false, error: 'Missing version field' };
      }

      if (!recipe.metadata || !recipe.metadata.name) {
        return { valid: false, error: 'Missing metadata or recipe name' };
      }

      if (!recipe.operations || !Array.isArray(recipe.operations)) {
        return { valid: false, error: 'Missing or invalid operations array' };
      }

      // Validate operations
      for (let i = 0; i < recipe.operations.length; i++) {
        const op = recipe.operations[i];
        if (!op.operation) {
          return { valid: false, error: `Operation ${i + 1} missing operation field` };
        }
        if (!op.name) {
          return { valid: false, error: `Operation ${i + 1} missing name field` };
        }
      }

      return { valid: true };
    } catch (error) {
      return { valid: false, error: error.message };
    }
  }

  // === EXAMPLE RECIPES ===
  getExampleRecipes() {
    return [
      {
        name: "Basic Web Encoding",
        description: "URL encode, then Base64 encode for web transmission",
        steps: [
          { id: 'url_encode', name: 'URL Encode (ASCII)', type: 'encode', category: 'base' },
          { id: 'base64_encode', name: 'Base64 Encode', type: 'encode', category: 'base' }
        ],
        tags: ['web', 'basic', 'encoding']
      },
      {
        name: "Caesar + Base64",
        description: "Caesar cipher followed by Base64 encoding",
        steps: [
          { id: 'caesar', name: 'Caesar Cipher', type: 'cipher', category: 'cipher', params: { shift: 13 } },
          { id: 'base64_encode', name: 'Base64 Encode', type: 'encode', category: 'base' }
        ],
        tags: ['cipher', 'classical', 'encoding']
      },
      {
        name: "Secure Password Encryption",
        description: "Compress data and encrypt with password using AES-GCM",
        steps: [
          { id: 'compress_encrypt', name: 'Compress + Encrypt', type: 'crypto', category: 'crypto', params: { password: '' } }
        ],
        tags: ['crypto', 'compression', 'secure']
      },
      {
        name: "Multi-Layer Obfuscation",
        description: "Multiple encoding layers for obfuscation",
        steps: [
          { id: 'base64_encode', name: 'Base64 Encode', type: 'encode', category: 'base' },
          { id: 'hex_encode', name: 'Hex Encode', type: 'encode', category: 'base' },
          { id: 'url_encode', name: 'URL Encode (ASCII)', type: 'encode', category: 'base' }
        ],
        tags: ['obfuscation', 'multi-layer', 'encoding']
      }
    ];
  }

  // === RECIPE SHARING ===
  generateShareableLink(recipe) {
    const compressed = this.compressRecipe(recipe);
    const encoded = btoa(JSON.stringify(compressed));
    return `${window.location.origin}${window.location.pathname}?recipe=${encoded}`;
  }

  parseShareableLink(url) {
    try {
      const urlParams = new URLSearchParams(url.split('?')[1]);
      const recipeParam = urlParams.get('recipe');
      if (!recipeParam) return null;

      const compressed = JSON.parse(atob(recipeParam));
      return this.decompressRecipe(compressed);
    } catch (error) {
      console.error('Failed to parse shareable link:', error);
      return null;
    }
  }

  compressRecipe(recipe) {
    // Simplified compression - remove unnecessary fields
    return {
      n: recipe.metadata.name,
      d: recipe.metadata.description,
      ops: recipe.steps.map(step => ({
        id: step.id,
        p: step.params
      }))
    };
  }

  decompressRecipe(compressed) {
    return {
      metadata: {
        name: compressed.n,
        description: compressed.d,
        created: new Date().toISOString(),
        author: 'Shared Recipe'
      },
      steps: compressed.ops.map(op => ({
        id: op.id,
        params: op.p || {}
      }))
    };
  }
}

// === BROWSER LOCAL STORAGE PERSISTENCE ===
const normaliseRecipeName = (n) => String(n == null ? '' : n).trim().toLowerCase();
function newRecipeId(used = new Set()) {
  for (;;) {
    const id = `r-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
    if (!used.has(id)) return id;
  }
}

export class RecipeStorage {
  constructor() {
    this.storageKey = 'encoder-recipes';
  }

  // What is in storage that the library cannot show: entries that are not
  // valid recipes, or a value that is not JSON at all. Nothing is written over
  // unreadable data until the user exports or discards it (D22).
  inspectStorage() {
    let raw = null;
    try { raw = localStorage.getItem(this.storageKey); } catch (e) { raw = null; }
    if (raw == null || raw === '') return { raw: null, corrupt: false, unreadable: 0, invalidEntries: [] };
    let parsed;
    try { parsed = JSON.parse(raw); } catch (e) { return { raw, corrupt: true, unreadable: 1, invalidEntries: [] }; }
    const arr = parsed && Array.isArray(parsed.recipes) ? parsed.recipes : (Array.isArray(parsed) ? parsed : null);
    if (!arr) return { raw, corrupt: true, unreadable: 1, invalidEntries: [] };
    const invalidEntries = arr.filter((r) => !(r && typeof r.name === 'string' && Array.isArray(r.steps)));
    return { raw, corrupt: false, unreadable: invalidEntries.length, invalidEntries };
  }

  // Drop the unreadable data (after the user exported it or chose to).
  discardUnreadable() {
    const info = this.inspectStorage();
    if (info.corrupt) { try { localStorage.removeItem(this.storageKey); } catch (e) { /* ignore */ } return; }
    const valid = this.listSavedRecipes();
    this._discarding = true;
    try { this.saveRecipes(valid); } finally { this._discarding = false; }
  }

  // Save recipes to localStorage
  saveRecipes(recipes) {
    try {
      const info = this._discarding ? { corrupt: false, invalidEntries: [] } : this.inspectStorage();
      if (info.corrupt) {
        const err = new Error('saved recipes in this browser could not be read - export or discard them first');
        err.name = 'StorageUnreadable';
        this.lastError = err;
        return false;
      }
      const list = Array.isArray(recipes) ? recipes : Array.from(recipes.values());
      const data = {
        version: '1.0.0',
        timestamp: new Date().toISOString(),
        // Entries the library cannot read are kept as they were.
        recipes: [...list, ...info.invalidEntries]
      };
      localStorage.setItem(this.storageKey, JSON.stringify(data));
      this.lastError = null;
      return true;
    } catch (error) {
      console.error('Failed to save recipes to localStorage:', error);
      this.lastError = error;
      return false;
    }
  }

  // Load recipes from localStorage
  loadRecipes() {
    try {
      const data = localStorage.getItem(this.storageKey);
      if (!data) return [];

      const parsed = JSON.parse(data);
      return parsed.recipes || [];
    } catch (error) {
      console.error('Failed to load recipes from localStorage:', error);
      return [];
    }
  }

  // Clear all recipes
  clearRecipes() {
    try {
      localStorage.removeItem(this.storageKey);
      return true;
    } catch (error) {
      console.error('Failed to clear recipes:', error);
      return false;
    }
  }

  // === NAMED / BOOKMARKED RECIPES (used by the recipe library UI) ===
  // Each entry: { name, steps, created }. Malformed entries are skipped so a
  // corrupt localStorage value can never crash the library.
  // Every entry gets a unique `id` (older entries are migrated in place the
  // first time they are listed), so two recipes with the same name can never
  // be renamed or deleted together.
  listSavedRecipes() {
    const arr = this.loadRecipes();
    if (!Array.isArray(arr)) return [];
    const list = arr.filter((r) => r && typeof r.name === 'string' && Array.isArray(r.steps));
    const used = new Set();
    let migrated = false;
    const out = list.map((r) => {
      if (typeof r.id === 'string' && r.id && !used.has(r.id)) { used.add(r.id); return r; }
      migrated = true;
      const id = newRecipeId(used);
      used.add(id);
      return { ...r, id };
    });
    if (migrated) this.saveRecipes(out);
    return out;
  }

  findByName(name) {
    const key = normaliseRecipeName(name);
    return this.listSavedRecipes().find((r) => normaliseRecipeName(r.name) === key) || null;
  }

  // "name", "name (2)", "name (3)" ... first one not in use.
  uniqueName(name) {
    const clean = String(name == null ? '' : name).trim();
    const taken = new Set(this.listSavedRecipes().map((r) => normaliseRecipeName(r.name)));
    if (!taken.has(normaliseRecipeName(clean))) return clean;
    const base = clean.replace(/\s\(\d+\)$/, '');
    for (let i = 2; i < 10000; i++) {
      const cand = `${base} (${i})`;
      if (!taken.has(normaliseRecipeName(cand))) return cand;
    }
    return `${base} (${Date.now()})`;
  }

  // Save with an explicit policy for an existing name:
  //   onConflict 'ask' (default) -> throws an Error with code 'NAME_EXISTS'
  //   'replace'                  -> overwrite that entry (keeps its id)
  //   'keepBoth'                 -> save under the next free "name (n)"
  // Returns { entry, replaced } where `replaced` is the overwritten entry.
  // Entries that keep secret values in clear are marked (`secrets`: count).
  // `extra`: { graph } for a branched Graph saved as a whole (kind 'graph').
  saveRecipeEntry(name, steps, onConflict = 'ask', extra = null) {
    let clean = String(name == null ? '' : name).trim();
    if (!clean) throw new Error('A name is required to save a recipe');
    const check = validateRecipeSteps(steps);
    if (!check.valid) throw new Error(check.error);
    let list = this.listSavedRecipes();
    const existing = list.find((r) => normaliseRecipeName(r.name) === normaliseRecipeName(clean)) || null;
    let replaced = null;
    let id = null;
    if (existing) {
      if (onConflict === 'replace') {
        replaced = existing;
        id = existing.id;
        list = list.filter((r) => r.id !== existing.id);
      } else if (onConflict === 'keepBoth') {
        clean = this.uniqueName(clean);
      } else {
        const err = new Error(`A recipe named "${existing.name}" already exists`);
        err.code = 'NAME_EXISTS';
        err.existing = existing;
        throw err;
      }
    }
    const entry = { id: id || newRecipeId(new Set(list.map((r) => r.id))), name: clean, steps, created: new Date().toISOString() };
    const secretCount = findSecrets(steps).length;
    if (secretCount) entry.secrets = secretCount;
    if (extra && extra.graph && Array.isArray(extra.graph.nodes)) {
      entry.kind = 'graph';
      entry.graph = { format: 'circuit-graph', nodes: extra.graph.nodes, connections: extra.graph.connections || [] };
      if (extra.secrets) entry.secrets = extra.secrets;
    }
    if (extra && Array.isArray(extra.variables) && extra.variables.length) entry.variables = extra.variables;
    const at = replaced ? this.listSavedRecipes().findIndex((r) => r.id === replaced.id) : -1;
    if (at >= 0) list.splice(at, 0, entry); else list.push(entry);
    this.writeOrThrow(list, steps);
    return { entry, replaced };
  }

  deleteRecipeById(id) {
    const list = this.listSavedRecipes();
    const index = list.findIndex((r) => r.id === id);
    if (index < 0) return { entry: null, index: -1 };
    const [entry] = list.splice(index, 1);
    this.saveRecipes(list);
    return { entry, index };
  }

  // Put a deleted entry back (undo). Keeps its id; renames it when the name was
  // taken again in the meantime.
  restoreRecipe(entry, index = -1) {
    if (!entry) return this.listSavedRecipes();
    const list = this.listSavedRecipes().filter((r) => r.id !== entry.id);
    const clash = list.some((r) => normaliseRecipeName(r.name) === normaliseRecipeName(entry.name));
    const back = clash ? { ...entry, name: this.uniqueName(entry.name) } : entry;
    if (index >= 0 && index <= list.length) list.splice(index, 0, back); else list.push(back);
    this.writeOrThrow(list, entry.steps);
    return list;
  }

  renameRecipeById(id, newName) {
    const clean = String(newName == null ? '' : newName).trim();
    if (!clean) throw new Error('A new name is required');
    const list = this.listSavedRecipes();
    const clash = list.find((r) => r.id !== id && normaliseRecipeName(r.name) === normaliseRecipeName(clean));
    if (clash) throw new Error(`a recipe named "${clash.name}" already exists`);
    this.saveRecipes(list.map((r) => (r.id === id ? { ...r, name: clean } : r)));
    return list;
  }

  writeOrThrow(list, steps) {
    if (this.saveRecipes(list)) return;
    const e = this.lastError;
    if (e && e.name === 'StorageUnreadable') { const u = new Error(e.message); u.code = 'STORAGE_UNREADABLE'; throw u; }
    const quota = e && (e.name === 'QuotaExceededError' || e.code === 22 || /quota/i.test(e.message || ''));
    const size = JSON.stringify(steps || []).length;
    throw new Error(quota
      ? `browser storage is full (about 5 MB per site; this recipe is ${(size / 1048576).toFixed(1)} MB) - not saved. Export it to a file or delete other saved recipes.`
      : `could not write to browser storage (${e && e.message ? e.message : 'unknown error'}) - not saved`);
  }

  saveNamedRecipe(name, steps) {
    const clean = String(name == null ? '' : name).trim();
    if (!clean) throw new Error('A name is required to save a recipe');
    const check = validateRecipeSteps(steps);
    if (!check.valid) throw new Error(check.error);
    const list = this.listSavedRecipes().filter((r) => r.name !== clean);
    list.push({ name: clean, steps, created: new Date().toISOString() });
    if (!this.saveRecipes(list)) {
      // Never report a save that did not happen (a full localStorage used to be silent).
      const e = this.lastError;
      const quota = e && (e.name === 'QuotaExceededError' || e.code === 22 || /quota/i.test(e.message || ''));
      const size = JSON.stringify(steps).length;
      throw new Error(quota
        ? `browser storage is full (about 5 MB per site; this recipe is ${(size / 1048576).toFixed(1)} MB) - not saved. Export it to a file or delete other saved recipes.`
        : `could not write to browser storage (${e && e.message ? e.message : 'unknown error'}) - not saved`);
    }
    return list;
  }

  deleteNamedRecipe(name) {
    const list = this.listSavedRecipes().filter((r) => r.name !== name);
    this.saveRecipes(list);
    return list;
  }

  renameNamedRecipe(oldName, newName) {
    const clean = String(newName == null ? '' : newName).trim();
    if (!clean) throw new Error('A new name is required');
    const list = this.listSavedRecipes().map((r) => (r.name === oldName ? { ...r, name: clean } : r));
    this.saveRecipes(list);
    return list;
  }

  // Get storage info
  getStorageInfo() {
    try {
      const data = localStorage.getItem(this.storageKey);
      if (!data) return { exists: false, size: 0, count: 0 };

      const parsed = JSON.parse(data);
      return {
        exists: true,
        size: data.length,
        count: parsed.recipes ? parsed.recipes.length : 0,
        timestamp: parsed.timestamp,
        version: parsed.version
      };
    } catch (error) {
      return { exists: false, error: error.message };
    }
  }
}

// === CLI-COMPATIBLE RECIPE FORMAT ===
// Loops round-trip through the CLI format too. A loop step is encoded as an
// operation entry carrying a `loop` discriminator plus its nested operations.
function stepToCliOp(step) {
  if (isLoopStep(step)) {
    const op = { loop: step.mode || 'repeat' };
    if ((step.mode || 'repeat') === 'forEach') {
      if (step.delimiter !== undefined) op.delimiter = step.delimiter;
      if (step.join !== undefined) op.join = step.join;
    } else {
      op.times = step.times;
    }
    if (Array.isArray(step.iterationParams) && step.iterationParams.length) {
      op.iterationParams = step.iterationParams;
    }
    op.operations = (step.steps || []).map(stepToCliOp);
    return op;
  }
  const op = { operation: step.id };
  if (step.params && Object.keys(step.params).length > 0) {
    op.parameters = step.params;
  }
  return op;
}

function cliOpToStep(op) {
  if (op && op.loop) {
    const step = { kind: 'loop', mode: op.loop };
    if (op.loop === 'forEach') {
      step.delimiter = op.delimiter !== undefined ? op.delimiter : '\n';
      step.join = op.join !== undefined ? op.join : step.delimiter;
    } else {
      step.times = op.times !== undefined ? op.times : 1;
    }
    if (Array.isArray(op.iterationParams)) step.iterationParams = op.iterationParams;
    step.steps = (op.operations || []).map(cliOpToStep);
    step.name = loopLabel(step);
    return step;
  }
  return { id: op.operation, params: op.parameters || {} };
}

export function convertToCliRecipe(recipe) {
  return {
    name: recipe.metadata.name,
    description: recipe.metadata.description,
    operations: recipe.steps.map(stepToCliOp)
  };
}

export function convertFromCliRecipe(cliRecipe) {
  return {
    metadata: {
      name: cliRecipe.name,
      description: cliRecipe.description || '',
      created: new Date().toISOString(),
      author: 'CLI Import'
    },
    steps: cliRecipe.operations.map(cliOpToStep)
  };
}

// ---------------------------------------------------------------------------
// Loop / sub-sequence model helpers (shared by UI + tests)
// ---------------------------------------------------------------------------
export function isLoopStep(step) {
  return !!step && step.kind === 'loop';
}

export function loopLabel(step) {
  if (!isLoopStep(step)) return step && step.name ? step.name : (step && step.id) || '';
  if ((step.mode || 'repeat') === 'forEach') {
    const d = step.delimiter === '' ? 'char' : (step.delimiter === '\n' || step.delimiter === undefined ? 'line' : JSON.stringify(step.delimiter));
    return `For each (${d})`;
  }
  return `Repeat x${step.times != null ? step.times : '?'}`;
}

// Append a step: into the last top-level loop (and recursively its last open
// loop) unless that loop was closed with `addAfter: true`.
export function appendIntoOpenLoop(steps, step) {
  const list = Array.isArray(steps) ? steps : [];
  const last = list[list.length - 1];
  if (!isLoopStep(last) || last.addAfter) return [...list, step];
  return [...list.slice(0, -1), { ...last, steps: appendIntoOpenLoop(last.steps || [], step) }];
}

// Create a fresh, empty loop step of the given mode.
export function makeLoopStep(mode = 'repeat') {
  if (mode === 'forEach') {
    const step = { kind: 'loop', mode: 'forEach', delimiter: '\n', join: '\n', steps: [] };
    step.name = loopLabel(step);
    return step;
  }
  const step = { kind: 'loop', mode: 'repeat', times: 2, steps: [] };
  step.name = loopLabel(step);
  return step;
}

// Recursively validate a recipe steps tree. Returns { valid, error }.
export function validateRecipeSteps(steps, path = 'steps') {
  if (!Array.isArray(steps)) {
    return { valid: false, error: `${path} must be an array` };
  }
  for (let i = 0; i < steps.length; i++) {
    const step = steps[i];
    const here = `${path}[${i}]`;
    if (!step || typeof step !== 'object') {
      return { valid: false, error: `${here} must be an object` };
    }
    if (isLoopStep(step)) {
      const mode = step.mode || 'repeat';
      if (mode !== 'repeat' && mode !== 'forEach') {
        return { valid: false, error: `${here} loop mode must be "repeat" or "forEach"` };
      }
      if (mode === 'repeat') {
        const t = parseInt(step.times, 10);
        if (!Number.isFinite(t) || t < 0) {
          return { valid: false, error: `${here} repeat loop needs a non-negative integer "times"` };
        }
      }
      if (step.iterationParams !== undefined && !Array.isArray(step.iterationParams)) {
        return { valid: false, error: `${here} iterationParams must be an array` };
      }
      const inner = validateRecipeSteps(step.steps || [], `${here}.steps`);
      if (!inner.valid) return inner;
    } else if (!step.id || typeof step.id !== 'string') {
      return { valid: false, error: `${here} must have a string "id" (operation name) or be a loop` };
    } else if (step.params !== undefined && (typeof step.params !== 'object' || step.params === null || Array.isArray(step.params))) {
      return { valid: false, error: `${here}.params must be an object` };
    }
  }
  return { valid: true };
}

// Normalise a loose steps tree into the canonical internal shape, filling in
// display name/type from an operations index when available. Pure; no UI.
// step.storeAs: "store this step's output as $name" (run variables).
const storeName = (v) => { const n = String(v == null ? '' : v).trim().replace(/^\$/, ''); return /^[A-Za-z_][A-Za-z0-9_]*$/.test(n) ? n : ''; };
// Variable flow fields of a step: storeAs, passThrough (with storeAs: pass the
// step's input on unchanged) and inputFrom (take the input from a variable).
const flowFields = (step) => ({
  ...(storeName(step.storeAs) ? { storeAs: storeName(step.storeAs) } : {}),
  ...(storeName(step.storeAs) && step.passThrough === true ? { passThrough: true } : {}),
  ...(storeName(step.inputFrom) ? { inputFrom: storeName(step.inputFrom) } : {}),
});
// step.secretParams: a non-empty list of parameter names, or nothing.
function secretList(v) {
  if (!Array.isArray(v)) return null;
  const out = [...new Set(v.filter((x) => typeof x === 'string' && x))];
  return out.length ? out : null;
}

// Numbers are stored as numbers whichever view wrote them ("5" -> 5).
function normaliseParams(opId, params) {
  if (!params || typeof params !== 'object') return {};
  const out = {};
  for (const [k, v] of Object.entries(params)) out[k] = normalizeParamValue(opId, k, v);
  return out;
}

export function normaliseRecipeSteps(steps, operationsIndex = null) {
  const lookup = operationsIndex instanceof Map
    ? operationsIndex
    : (operationsIndex ? new Map(Object.entries(operationsIndex)) : null);
  const norm = (list) => (list || []).map(step => {
    if (isLoopStep(step)) {
      const mode = step.mode || 'repeat';
      const out = { kind: 'loop', mode };
      if (mode === 'forEach') {
        out.delimiter = step.delimiter !== undefined ? step.delimiter : '\n';
        out.join = step.join !== undefined ? step.join : out.delimiter;
      } else {
        out.times = step.times !== undefined ? step.times : 1;
      }
      if (Array.isArray(step.iterationParams)) out.iterationParams = step.iterationParams;
      out.steps = norm(step.steps);
      if (step.addAfter) out.addAfter = true; // editor choice: new steps go after this loop
      out.name = step.name || loopLabel(out);
      return out;
    }
    const op = lookup ? lookup.get(step.id) : null;
    return {
      id: step.id,
      name: step.name || (op ? op.name : step.id),
      type: step.type || (op ? op.type : 'operation'),
      params: normaliseParams(step.id, step.params),
      // fields the user marked "treat as secret" on this step
      ...(secretList(step.secretParams) ? { secretParams: secretList(step.secretParams) } : {}),
      ...flowFields(step)
    };
  });
  return norm(steps);
}

// === RECIPE AS CODE (canonical JSON used by the in-browser code panel) ===
export const RECIPE_CODE_FORMAT = 'cipher-recipe';
export const RECIPE_CODE_VERSION = '2.0.0';

// `variables`: the panel's user variables (computed ones never), already
// stripped of locked values when exporting "without secrets".
export function recipeToCode(steps, metadata = {}, variables = null) {
  const doc = {
    format: RECIPE_CODE_FORMAT,
    version: RECIPE_CODE_VERSION,
    ...(metadata && Object.keys(metadata).length ? { metadata } : {}),
    ...(Array.isArray(variables) && variables.length ? { variables: variables.map(({ id, ...v }) => v) } : {}),
    steps: stripForCode(steps)
  };
  return JSON.stringify(doc, null, 2);
}

// Keep the code view focused on meaning (id/params and loop structure); drop
// derived display fields so the panel stays readable and paste-friendly.
function stripForCode(steps) {
  return (steps || []).map(step => {
    if (isLoopStep(step)) {
      const mode = step.mode || 'repeat';
      const out = { kind: 'loop', mode };
      if (mode === 'forEach') {
        out.delimiter = step.delimiter !== undefined ? step.delimiter : '\n';
        out.join = step.join !== undefined ? step.join : out.delimiter;
      } else {
        out.times = step.times !== undefined ? step.times : 1;
      }
      if (Array.isArray(step.iterationParams) && step.iterationParams.length) {
        out.iterationParams = step.iterationParams;
      }
      out.steps = stripForCode(step.steps);
      if (step.addAfter) out.addAfter = true;
      return out;
    }
    const out = { id: step.id };
    if (step.params && Object.keys(step.params).length > 0) {
      // attached files kept as bytes are written as data URLs (the file form recipes carry)
      out.params = Object.fromEntries(Object.entries(step.params).map(([k, v]) => [k, isBytesParam(v) ? bytesParamToDataUrl(v) : v]));
    }
    if (secretList(step.secretParams)) out.secretParams = secretList(step.secretParams);
    Object.assign(out, flowFields(step));
    return out;
  });
}

// Formats the shared parser understands, with the newest major version each
// one is known in. Anything newer still loads, with a warning.
const KNOWN_RECIPE_FORMATS = {
  'cipher-recipe': 2,   // code panel + export (current)
  'encoder-recipe': 1,  // older RecipeManager files, e.g. aesFromPrimitives.recipe.json
};

const majorOf = (v) => {
  const m = /^\s*v?(\d+)/.exec(String(v == null ? '' : v));
  return m ? parseInt(m[1], 10) : null;
};

function collectUnknownOps(steps, lookup, out = new Set()) {
  for (const s of (steps || [])) {
    if (isLoopStep(s)) collectUnknownOps(s.steps, lookup, out);
    else if (s && s.id && !lookup.has(s.id)) out.add(s.id);
  }
  return out;
}

// ONE parser for every place a recipe comes in (code panel, Import button,
// saved recipes): accepts
//   - a bare steps array
//   - { format: "cipher-recipe", version, steps }        (code panel / export)
//   - { name, version, steps }                            (older exports)
//   - { format: "encoder-recipe", operations: [...] }     (older recipe files)
//   - { name, operations: [...] }                         (CLI format)
// Returns { steps, warnings, format, version, metadata }. Throws an Error with
// a clear message when the input is not a recipe at all.
export function parseRecipeDocument(input, operationsIndex = null) {
  let data = input;
  if (typeof input === 'string') {
    try {
      data = JSON.parse(input);
    } catch (e) {
      throw new Error(`Invalid JSON: ${e.message}`);
    }
  }
  const warnings = [];
  let format = null;
  let version = null;
  let metadata = {};
  let steps;
  if (Array.isArray(data)) {
    steps = data;
  } else if (data && typeof data === 'object') {
    format = typeof data.format === 'string' ? data.format : null;
    version = data.version != null ? String(data.version) : null;
    metadata = (data.metadata && typeof data.metadata === 'object') ? data.metadata : (data.name ? { name: data.name } : {});
    if (format === 'circuit-graph' || (Array.isArray(data.nodes) && Array.isArray(data.connections))) {
      throw new Error('This is a Graph export, not a recipe - import it with Import in the Graph view');
    }
    if (Array.isArray(data.steps)) steps = data.steps;
    else if (Array.isArray(data.operations)) steps = data.operations.map(cliOpToStep);
    else {
      throw new Error(format
        ? `Unknown recipe format "${format}" - expected "cipher-recipe" with a "steps" array`
        : 'Not a recipe: expected a steps array, a "cipher-recipe" document or an "operations" list');
    }
    if (format && !(format in KNOWN_RECIPE_FORMATS)) {
      warnings.push(`Unknown format "${format}" - read as a recipe, check the result`);
    } else if (format && version != null) {
      const major = majorOf(version);
      const known = KNOWN_RECIPE_FORMATS[format];
      if (major != null && major > known) {
        warnings.push(`${format} version ${version} is newer than this app supports (${known}.x) - some fields may be ignored`);
      }
    }
  } else {
    throw new Error('Not a recipe: expected a steps array, a "cipher-recipe" document or an "operations" list');
  }
  const check = validateRecipeSteps(steps);
  if (!check.valid) throw new Error(check.error);
  const lookup = operationsIndex instanceof Map
    ? operationsIndex
    : (operationsIndex ? new Map(Object.entries(operationsIndex)) : null);
  if (lookup && lookup.size) {
    const unknown = [...collectUnknownOps(steps, lookup)];
    if (unknown.length) warnings.push(`Unknown operation${unknown.length === 1 ? '' : 's'}: ${unknown.slice(0, 5).join(', ')}${unknown.length > 5 ? ', ...' : ''}`);
  }
  const variables = data && !Array.isArray(data) && Array.isArray(data.variables)
    ? data.variables.filter((v) => v && typeof v === 'object' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(String(v.name || ''))).map((v) => ({ name: String(v.name), value: v.value == null ? '' : String(v.value), format: ['text', 'hex', 'base64'].includes(v.format) ? v.format : 'text', secret: !!v.secret, ...(v.file ? { file: true, fileName: String(v.fileName || '') } : {}) }))
    : [];
  return { steps: normaliseRecipeSteps(steps, operationsIndex), warnings, format, version, metadata, variables };
}

// Parse code-panel text back into canonical steps. Throws a clear Error with a
// human message on malformed input so callers can surface it inline.
export function codeToRecipe(text, operationsIndex = null) {
  return parseRecipeDocument(text, operationsIndex).steps;
}

// Readable file name for an exported recipe, e.g.
// "cipher-recipe-base64-encode-hex-encode-2026-12-09.recipe.json".
export function recipeExportFilename(steps, name = '', date = new Date()) {
  const slug = (s) => String(s || '').toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '')
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48);
  let base = slug(name);
  if (!base) {
    const ids = (steps || []).map((s) => (isLoopStep(s) ? (s.mode === 'forEach' ? 'foreach' : 'loop') : s.id)).filter(Boolean);
    base = slug(ids.slice(0, 3).join('-')) + (ids.length > 3 ? `-and-${ids.length - 3}-more` : '');
  }
  const d = date.toISOString().slice(0, 10);
  return `cipher-recipe-${base ? `${base}-` : ''}${d}.recipe.json`;
}

// ---------------------------------------------------------------------------
// Recipe <-> graph conversion (so recipes/presets load in the circuit view)
// ---------------------------------------------------------------------------
// Flatten a recipe tree into a pure linear op list. `repeat` loops are
// unrolled (fully equivalent to the loop); `forEach` loops cannot be a static
// linear chain (they split/map/join at runtime) and are linear-only, so a
// clear error is thrown rather than silently approximating them.
export function flattenRecipe(steps) {
  const out = [];
  const walk = (list) => {
    for (const step of (list || [])) {
      if (isLoopStep(step)) {
        const mode = step.mode || 'repeat';
        if (mode === 'forEach') {
          throw new Error('forEach loops run in linear mode only and cannot be flattened into the graph');
        }
        const times = parseInt(step.times, 10) || 0;
        for (let i = 0; i < times; i++) {
          walk(applyIterationParamsLocal(step.steps, step.iterationParams, i));
        }
      } else {
        out.push({ id: step.id, name: step.name, type: step.type, params: step.params || {}, ...(secretList(step.secretParams) ? { secretParams: secretList(step.secretParams) } : {}), ...flowFields(step) });
      }
    }
  };
  walk(steps);
  return out;
}

function applyIterationParamsLocal(children, iterationParams, i) {
  if (!Array.isArray(iterationParams) || !iterationParams[i]) return children;
  const overrides = iterationParams[i];
  return (children || []).map((child, idx) => {
    const ov = overrides[idx] !== undefined ? overrides[idx] : overrides[String(idx)];
    if (!ov || typeof ov !== 'object') return child;
    return { ...child, params: { ...(child.params || {}), ...ov } };
  });
}

// Build graph nodes + connections (compatible with circuit.js
// serializeGraph/deserializeGraph and executeGraph) from a recipe. The result
// is a strictly linear input -> op -> ... -> output chain, so it is acyclic by
// construction and never reintroduces the cycles the graph forbids.
//
// Loops (repeat and forEach, nested or not) become ONE loop group node that
// carries the loop step verbatim and runs it through the recipe engine, so a
// recipe survives a Linear -> Graph -> Linear round trip unchanged. Pass
// { loops: 'unroll' } for the old behaviour (repeat unrolled, forEach throws).
// Nodes are auto-laid out in rows of `perRow` (default 4).
export function recipeToGraph(steps, operationsIndex = null, options = {}) {
  const lookup = operationsIndex instanceof Map
    ? operationsIndex
    : (operationsIndex ? new Map(Object.entries(operationsIndex)) : null);
  const flat = options.loops === 'unroll' ? flattenRecipe(steps) : (steps || []);

  const nodes = [{
    id: 'input', type: 'input', name: 'Input', position: { x: 60, y: 160 },
    outputs: ['output'], value: ''
  }];
  const connections = [];
  let prevId = 'input';

  flat.forEach((step, i) => {
    let node;
    if (isLoopStep(step)) {
      node = makeLoopNode(step, `loop-${i + 1}`);
    } else {
      const op = lookup ? lookup.get(step.id) : null;
      const operation = op || { id: step.id, name: step.name || step.id, params: Object.keys(step.params || {}) };
      const parameters = {};
      (operation.params || Object.keys(step.params || {})).forEach(p => {
        // absent stays absent (undefined): the field shows the default and the
        // default runs, exactly as in the linear view
        parameters[p] = step.params ? step.params[p] : undefined;
      });
      node = {
        id: `op-${i + 1}`, type: 'operation', name: operation.name || step.id,
        operation, position: { x: 0, y: 0 },
        inputs: ['input'], outputs: ['output'], parameters,
        ...(secretList(step.secretParams) ? { secretParams: secretList(step.secretParams) } : {}),
        ...flowFields(step)
      };
    }
    nodes.push(node);
    connections.push({
      id: `conn-${prevId}-${node.id}`, from: prevId, fromPort: 'output',
      to: node.id, toPort: 'input', kind: 'data'
    });
    prevId = node.id;
  });

  const outputId = 'output';
  nodes.push({
    id: outputId, type: 'output', name: 'Output', position: { x: 320, y: 160 },
    inputs: ['input'], value: ''
  });
  // Only wire input straight to output when the recipe actually has steps; an
  // empty recipe keeps a blank canvas (input and output unconnected).
  if (flat.length) {
    connections.push({
      id: `conn-${prevId}-${outputId}`, from: prevId, fromPort: 'output',
      to: outputId, toPort: 'input', kind: 'data'
    });
  }

  if (!flat.length) return { nodes, connections };
  return { nodes: layoutNodes(nodes, connections, { perRow: options.perRow || 4 }), connections };
}

// Linearise a graph back into a flat recipe by following the data chain from
// the input node to the output node. Branches/parameter wires are ignored (the
// linear recipe captures the main data path). Used to keep the code panel in
// sync when the user edits the circuit directly.
export function graphToRecipe(nodes, connections) {
  const dataEdges = (connections || []).filter(c => (!c.toPort || c.toPort === 'input') && c.kind !== 'parameter');
  const byFrom = new Map();
  for (const c of dataEdges) {
    if (!byFrom.has(c.from)) byFrom.set(c.from, c);
  }
  const nodeById = new Map((nodes || []).map(n => [n.id, n]));
  const steps = [];
  const seen = new Set();
  let currentId = 'input';
  while (byFrom.has(currentId)) {
    const edge = byFrom.get(currentId);
    const next = nodeById.get(edge.to);
    if (!next || seen.has(next.id)) break;
    seen.add(next.id);
    if (isLoopNode(next)) {
      steps.push(JSON.parse(JSON.stringify(next.loop)));
    } else if (next.type === 'operation' && next.operation && next.operation.id) {
      steps.push({
        id: next.operation.id,
        name: next.name || next.operation.name || next.operation.id,
        type: next.operation.type || 'operation',
        params: Object.fromEntries(Object.entries(next.parameters || {}).filter(([, v]) => v !== undefined)),
        ...(secretList(next.secretParams) ? { secretParams: secretList(next.secretParams) } : {}),
        ...flowFields(next)
      });
    }
    currentId = next.id;
  }
  return steps;
}

// ---------------------------------------------------------------------------
// EXAMPLE-RECIPE / PRESET LIBRARY
// ---------------------------------------------------------------------------
// Practical, end-to-end workflows that show real crypto / analysis usage - not
// just single transforms. Each preset carries ordered steps WITH params (steps
// may include loops). A `sample` string pre-fills the Input so the preset runs
// immediately. Presets load into BOTH the linear recipe and the graph (loops
// are unrolled for the graph, like any recipe). Several are drawn straight from
// the research workflows (PQC harvest-now-decrypt-later, JWT alg attacks,
// invisible-unicode smuggling, PowerShell phishing, AES from primitives).

// The AES-128-from-primitives recipe is kept as data (FIPS-197 C.1 KAT) and
// converted to internal steps on demand.
function aesPrimitivesSteps() {
  return (aesPrimitivesRecipe.operations || []).map((op) => ({
    id: op.operation,
    params: op.parameters || {},
  }));
}

export const PRESETS = [
  {
    id: 'powershell-phishing',
    name: 'PowerShell phishing triage',
    category: 'Incident response',
    description: 'Decode a base64 PowerShell -EncodedCommand (UTF-16LE), pull out the URLs it reaches for, and defang them for safe reporting.',
    sample: 'SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AbQBhAGwAaQBjAGkAbwB1AHMALgBlAHgAYQBtAHAAbABlAC4AYwBvAG0ALwBzAHQAYQBnAGUAMgAuAHAAcwAxACcAKQA=',
    steps: [
      { id: 'powershell_encodedcommand_decode' },
      { id: 'extract_urls' },
      { id: 'defang_url' },
    ],
  },
  {
    id: 'cryptogram-solve',
    name: 'Cryptogram auto-solve',
    category: 'Classical ciphers',
    description: 'Automatically break a classical cipher (Caesar / substitution / Vigenere) by frequency analysis. Tip: Detect Cipher Type on the same ciphertext first to see the candidates. Sample is a Caesar-shifted sentence.',
    // A longer ciphertext: on a 35-letter pangram the substitution solver can
    // overfit and outscore the true Caesar answer.
    sample: 'Wkh vhfuhw phhwlqj zloo wdnh sodfh dw wkh rog vwdwlrq rq Iulgdb hyhqlqj. Eulqj wkh grfxphqwv dqg whoo qr rqh derxw lw.',
    steps: [
      { id: 'auto_solve_cipher' },
    ],
  },
  {
    id: 'ioc-triage',
    name: 'IoC extraction + defang',
    category: 'Incident response',
    description: 'Pull URLs out of a block of report text and defang them so they are safe to paste into tickets and emails.',
    sample: 'Beacon callbacks observed to http://malicious.example.com/gate.php and https://cdn.bad-domain.net/x. Secondary: http://203.0.113.7/a.',
    steps: [
      { id: 'extract_urls' },
      { id: 'defang_url' },
    ],
  },
  {
    id: 'invisible-unicode',
    name: 'Invisible-unicode reveal',
    category: 'Steganography',
    description: 'Round-trip the zero-width smuggling technique: the Input is the SECRET, which is hidden inside zero-width characters attached to an innocent-looking cover sentence, then recovered. Demonstrates text-channel data smuggling.',
    sample: 'TOP-SECRET',
    steps: [
      { id: 'zero_width_encode', params: { zwCover: 'This looks like an ordinary sentence.' } },
      { id: 'zero_width_decode' },
    ],
  },
  {
    id: 'loop-rounds',
    name: 'Loop demo (triple Base64)',
    category: 'Sequence engine',
    description: 'A repeat loop that Base64-encodes its input 3 times, piping each pass into the next. Shows the bounded pipeline loop; unrolls cleanly into the graph.',
    sample: 'Baysec',
    steps: [
      { kind: 'loop', mode: 'repeat', times: 3, steps: [{ id: 'base64_encode' }] },
    ],
  },
  {
    id: 'aes-from-primitives',
    name: 'AES-128 from primitives (FIPS-197)',
    category: 'Block cipher internals',
    description: 'Reconstructs one AES-128 block from the primitive kit: initial AddRoundKey, 9 full rounds, and the final round. Input is a 16-byte plaintext hex; matches FIPS-197 C.1 (00112233445566778899aabbccddeeff -> 69c4e0d86a7b0430d8cdb78070b4c55a).',
    sample: aesPrimitivesRecipe.metadata && aesPrimitivesRecipe.metadata.input ? aesPrimitivesRecipe.metadata.input : '00112233445566778899aabbccddeeff',
    steps: aesPrimitivesSteps(),
  },
  {
    id: 'password-file-encrypt',
    name: 'Password file encryption',
    category: 'Crypto',
    description: 'Encrypt text to a self-contained, password-protected blob (PBKDF2 + AES-GCM). Use Password Decrypt with the same password to recover it. Sample password: changeme.',
    sample: 'Confidential: quarterly figures attached.',
    steps: [
      { id: 'password_encrypt', params: { password: 'changeme' } },
    ],
  },
  {
    id: 'pqc-harvest-now',
    name: 'PQC hybrid KEM (harvest-now-decrypt-later)',
    category: 'Post-quantum',
    description: 'Generate a hybrid X25519 + ML-KEM-768 keypair - the "harvest now, decrypt later" countermeasure. The input is only a label: a fresh keypair is generated on every run. Copy the PublicKey from the output into a Hybrid KEM Encapsulate step to produce a shared secret + ciphertext for a recipient.',
    sample: 'recipient keypair',
    steps: [
      { id: 'hybrid_kem_keygen', params: { hybridSuite: 'X25519MLKEM768' } },
    ],
  },
  {
    // Each step consumes the previous step's output meaningfully (file ->
    // strings -> URLs -> defanged URLs). Full static triage of a file (PE/ELF
    // parsing, packer detection, capabilities, YARA) lives in the Files view.
    id: 'binary-triage',
    name: 'Binary strings to IoCs',
    category: 'Binary analysis',
    description: 'Extract printable strings from a binary, keep the URLs and defang them. Upload your own file to the Input to run it on that file. Full static triage of a file: Files view.',
    sample: 'data:application/octet-stream;base64,TVqQAAMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVGhpcyBwcm9ncmFtIGNhbm5vdCBiZSBydW4gaW4gRE9TIG1vZGUuAAAAaHR0cDovL3VwZGF0ZS5ldmlsLWNkbi5leGFtcGxlL3BheWxvYWQuYmluAABDOlxVc2Vyc1xkZXZcbG9hZGVyXFJlbGVhc2VcbG9hZGVyLnBkYgAAaHR0cHM6Ly8yMDMuMC4xMTMuNTAvZ2F0ZS5waHAAAE1vemlsbGEvNS4wIChXaW5kb3dzIE5UIDEwLjA7IFdpbjY0OyB4NjQpAAAAAAAAAAAAAAAAAAAAAAA=',
    steps: [
      { id: 'strings_extract', params: { stringsMinLen: 6, stringsEncoding: 'ascii' } },
      { id: 'extract_urls' },
      { id: 'defang_url' },
    ],
  },
  {
    id: 'jwt-none-attack',
    name: 'JWT alg=none attack',
    category: 'Web / tokens',
    description: 'Forge an unsigned alg=none variant of a JWT (CVE-2015-9235 class) - the classic bypass when a backend fails to enforce the signature algorithm. Tip: run Decode JWT on the same token first to inspect its claims.',
    sample: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkJheXNlYyBEZW1vIiwicm9sZSI6InVzZXIiLCJpYXQiOjE3MDAwMDAwMDB9.fXBNBHPIZ8YFloCBxY0Kmg-7EJG76c7ZLinKBekyWLk',
    steps: [
      { id: 'jwt_attack_none' },
    ],
  },
  {
    id: 'jwt-crack-secret',
    name: 'JWT HMAC secret crack',
    category: 'Web / tokens',
    description: 'Dictionary-attack the HMAC signing secret of an HS256/384/512 token using the bundled common-jwt-secrets list (this sample is signed with "secret").',
    sample: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkJheXNlYyBEZW1vIiwicm9sZSI6InVzZXIiLCJpYXQiOjE3MDAwMDAwMDB9.fXBNBHPIZ8YFloCBxY0Kmg-7EJG76c7ZLinKBekyWLk',
    steps: [
      { id: 'jwt_crack_secret', params: { jwtWordlist: '', jwtWordlistName: 'common-jwt-secrets' } },
    ],
  },
  {
    id: 'hash-crack',
    name: 'Hash cracking (dictionary)',
    category: 'Password cracking',
    description: 'Dictionary attack over a hash string with the bundled common-passwords list, auto-detecting the algorithm by length. Tip: run Identify Hash Type on the same input first to confirm the algorithm. Sample is md5("password").',
    sample: '5f4dcc3b5aa765d61d8327deb882cf99',
    steps: [
      { id: 'crack_hash', params: { wordlistName: 'common-passwords', wordlist: '', hashType: 'auto', rules: '' } },
    ],
  },
];

// Filter to presets whose every operation id is currently registered (loops are
// always allowed). Keeps the menu honest if an op has not landed yet.
export function getAvailablePresets(operationIds) {
  const has = operationIds instanceof Set ? operationIds : new Set(operationIds || []);
  const allPresent = (steps) => (steps || []).every((s) => {
    if (isLoopStep(s)) return allPresent(s.steps);
    return has.has(s.id);
  });
  if (!has.size) return PRESETS.slice();
  return PRESETS.filter((p) => allPresent(p.steps));
}

// Turn a preset into canonical internal recipe steps (name/type filled in from
// the operations index). Pure; the caller applies it to state.
export function presetToRecipe(preset, operationsIndex = null) {
  if (!preset || !Array.isArray(preset.steps)) return [];
  return normaliseRecipeSteps(preset.steps, operationsIndex);
}

// Default export
export default RecipeManager;
// Operations that do not read their input (key generators, random data,
// UUIDs, timestamps ...): a recipe that starts with one runs on an empty Input.
export const RUNS_WITHOUT_INPUT = new Set([
  'pgp_generate_keypair', 'rsa_generate', 'aes_generate', 'mlkem_keygen', 'mldsa_keygen', 'slhdsa_keygen', 'falcon_keygen',
  'hybrid_kem_keygen', 'ed25519_keygen', 'ed448_keygen', 'x25519_keygen', 'x448_keygen', 'dh_generate', 'ec_keygen', 'vic_keygen',
  'sbox_generate', 'generate_string', 'generate_uuid', 'random_bytes', 'random_int',
  'mersenne_twister', 'lcg', 'xorshift128', 'hmac_drbg', 'seq_op', 'shellcode_nop_sled', 'shellcode_pattern', 'csrf_token',
  'generate_timestamps'
]);
export function recipeRunsWithoutInput(steps) {
  let first = (steps || [])[0];
  while (first && isLoopStep(first)) first = (first.steps || [])[0];
  return !!(first && RUNS_WITHOUT_INPUT.has(first.id));
}
