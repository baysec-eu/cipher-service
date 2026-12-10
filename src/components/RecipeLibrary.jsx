import React, { useState, useMemo, useCallback, useRef, useEffect, useContext } from 'react';
import { VariablesContext } from './VariablesPanel.jsx';
import { lockedWithValue, persistableVars } from '../lib/variablesModel.js';
import { Library, ChevronDown, ChevronRight, BookmarkPlus, Play, Trash2, Pencil, Undo2 } from 'lucide-react';
import { operations } from '../lib/opCatalog.js';
import {
  getAvailablePresets,
  presetToRecipe,
  parseRecipeDocument,
  RecipeStorage,
} from '../lib/recipes.js';
import { offloadLargeParams, restoreLargeParams, deleteAttachments, attachmentIds } from '../lib/attachmentStore.js';
import { prepareStepsWithSecrets, askAboutSecrets } from './SecretsDialog.jsx';
import { findGraphSecrets, stripGraphSecrets, structuralNodes } from '../lib/graphSecrets.js';
import './RecipeLibrary.css';

const opsIndex = new Map(operations.map((o) => [o.id, o]));
const opIdSet = new Set(operations.map((o) => o.id));
const storage = new RecipeStorage();
const UNDO_MS = 15000;

// Unified recipe library, docked next to the recipe code panel. Shows built-in
// example workflows ("Examples") and the user's own saved recipes ("My
// recipes"), both one-click loadable into the linear recipe, the graph and the
// code panel. Saved recipes persist in localStorage (via RecipeStorage); each
// has a unique id, so equal names never collide on rename / delete. Saving
// over an existing name asks (replace / keep both); delete asks and can be
// undone.
// getGraph(): the full graph model when the Graph is not a plain chain (saved
// whole, never as a lossy main chain); onLoadGraph(graph, steps) opens it.
const RecipeLibrary = ({ recipe, onLoad, saveDisabled = false, getGraph = null, onLoadGraph = null }) => {
  const [collapsed, setCollapsed] = useState(true);
  // Panel variables travel with a saved entry (locked values per the secrets choice).
  const varsCtx = useContext(VariablesContext);
  const varsCtxRef = useRef(varsCtx);
  varsCtxRef.current = varsCtx;
  const mergeEntryVars = (entry) => (Array.isArray(entry.variables) && entry.variables.length && varsCtxRef.current.mergeVars ? varsCtxRef.current.mergeVars(entry.variables) : []);
  const [saved, setSaved] = useState(() => {
    try { return storage.listSavedRecipes(); } catch (e) { return []; }
  });
  const [saveName, setSaveName] = useState('');
  const [notice, setNotice] = useState('');
  const [conflict, setConflict] = useState(null);     // { name, existing, toStore, moved }
  const [confirmDelete, setConfirmDelete] = useState(null); // entry id
  const [undo, setUndo] = useState(null);             // { entry, index }
  const [storageInfo, setStorageInfo] = useState(() => { try { return storage.inspectStorage(); } catch (e) { return { unreadable: 0 }; } });
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const undoTimer = useRef(null);

  const presets = useMemo(() => getAvailablePresets(opIdSet), []);

  const refreshSaved = useCallback(() => {
    try { setSaved(storage.listSavedRecipes()); } catch (e) { setSaved([]); }
    try { setStorageInfo(storage.inspectStorage()); } catch (e) { /* ignore */ }
  }, []);

  // Unreadable stored data: offer the raw text as a file before anything
  // could overwrite it.
  const exportRaw = () => {
    const raw = storageInfo && storageInfo.raw ? storageInfo.raw : '';
    const blob = new Blob([raw], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cipher-saved-recipes-raw-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };
  const discardRaw = () => {
    try { storage.discardUnreadable(); setNotice('Unreadable saved data discarded'); } catch (e) { setNotice(`Discard failed: ${e.message}`); }
    setConfirmDiscard(false);
    refreshSaved();
  };

  // Attachments of a deleted recipe are removed only once undo has expired.
  const finaliseUndo = useCallback((u) => {
    if (u && u.entry) deleteAttachments(attachmentIds(u.entry.steps)).catch(() => {});
  }, []);
  useEffect(() => () => { if (undoTimer.current) clearTimeout(undoTimer.current); }, []);

  const loadPreset = useCallback((preset) => {
    const steps = presetToRecipe(preset, opsIndex);
    onLoad(steps, preset.sample);
    setNotice(`Loaded example: ${preset.name}`);
    setCollapsed(true);
  }, [onLoad]);

  const loadSaved = useCallback(async (entry) => {
    if (entry.kind === 'graph' && entry.graph && onLoadGraph) {
      let steps = [];
      try { steps = parseRecipeDocument(entry.steps || [], opsIndex).steps; } catch { steps = []; }
      onLoadGraph(entry.graph, steps);
      const toFillG = mergeEntryVars(entry);
      setNotice(`Loaded graph: ${entry.name}${toFillG.length ? ` - fill in ${toFillG.map((n) => `$${n}`).join(', ')}` : ''}`);
      setCollapsed(true);
      return;
    }
    let steps;
    let missing = [];
    let warnings = [];
    try {
      // Large attachments are kept in IndexedDB; put them back first.
      let raw = entry.steps;
      if (attachmentIds(raw).length) {
        const r = await restoreLargeParams(raw);
        raw = r.steps; missing = r.missing;
      }
      const parsed = parseRecipeDocument(raw, opsIndex);
      steps = parsed.steps; warnings = parsed.warnings;
    } catch (e) {
      setNotice(`Could not load "${entry.name}": ${e.message}`);
      return;
    }
    onLoad(steps, undefined);
    const toFill = mergeEntryVars(entry);
    const extra = [
      toFill.length ? `fill in ${toFill.map((n) => `$${n}`).join(', ')} (saved without secrets)` : '',
      missing.length ? `${missing.length} attached file(s) are missing from this browser's storage - attach them again` : '',
      ...warnings,
    ].filter(Boolean);
    setNotice(extra.length ? `Loaded "${entry.name}" - ${extra.join('; ')}` : `Loaded recipe: ${entry.name}`);
    setCollapsed(!extra.length);
  }, [onLoad, onLoadGraph]);

  const writeEntry = useCallback((name, toStore, moved, mode, extra = null) => {
    try {
      const { entry, replaced } = storage.saveRecipeEntry(name, toStore, mode, extra);
      if (replaced) deleteAttachments(attachmentIds(replaced.steps)).catch(() => {});
      setSaveName('');
      setConflict(null);
      refreshSaved();
      const how = replaced ? 'Replaced' : 'Saved';
      const what = entry.kind === 'graph' ? `graph (${entry.graph.nodes.length} nodes)` : 'recipe';
      setNotice(moved ? `${how} ${what}: ${entry.name} (${moved} large attachment(s) kept in browser storage)` : `${how} ${what}: ${entry.name}`);
      return true;
    } catch (e) {
      if (e.code === 'STORAGE_UNREADABLE') {
        if (moved) deleteAttachments(attachmentIds(toStore)).catch(() => {});
        setConflict(null);
        setNotice('Not saved: saved recipes in this browser could not be read - export or discard them first');
        refreshSaved();
        return false;
      }
      if (e.code === 'NAME_EXISTS') {
        setConflict({ name, existing: e.existing, toStore, moved, extra });
        setCollapsed(false);
        return false;
      }
      if (moved) deleteAttachments(attachmentIds(toStore)).catch(() => {});
      setConflict(null);
      setNotice(`Save failed: ${e.message}`);
      setCollapsed(false); // the notice lives in the body: make the failure visible
      return false;
    }
  }, [refreshSaved]);

  const saveCurrent = useCallback(async () => {
    const name = saveName.trim();
    if (!name) { setNotice('Enter a name to save the current recipe'); setCollapsed(false); return; }
    // A branched graph is saved whole (never as its main chain only).
    const graph = getGraph ? getGraph() : null;
    if (graph && Array.isArray(graph.nodes)) {
      const pv = varsCtxRef.current.panel || [];
      const found = [...findGraphSecrets(graph.nodes, graph.connections), ...lockedWithValue(pv).map((v) => ({ variable: v.name, label: `$${v.name}` }))];
      let nodesOut = graph.nodes;
      let stripVars = false;
      if (found.length) {
        const choice = await askAboutSecrets(found, 'save');
        if (choice === 'cancel') { setNotice('Not saved'); setCollapsed(false); return; }
        if (choice === 'without') { nodesOut = structuralNodes(stripGraphSecrets(graph.nodes, graph.connections)); stripVars = true; }
      }
      const variables = persistableVars(pv, { stripLocked: stripVars }).map(({ id, ...v }) => v);
      writeEntry(name, graph.steps || recipe || [], 0, 'ask', { graph: { nodes: nodesOut, connections: graph.connections }, secrets: found.length && !stripVars ? found.length : 0, variables });
      return;
    }
    if (!recipe || recipe.length === 0) { setNotice('The recipe is empty - add steps first'); setCollapsed(false); return; }
    // secrets (passwords, keys): ask once - with / without (fields left empty) / cancel
    const prep = await prepareStepsWithSecrets(recipe, 'save', varsCtxRef.current.panel || []);
    if (!prep) { setNotice('Not saved'); setCollapsed(false); return; }
    const source = prep.steps;
    let toStore = source;
    let moved = 0;
    try {
      // Attachments over 256 KB go to IndexedDB so localStorage (about 5 MB) is not blown.
      const r = await offloadLargeParams(source);
      toStore = r.steps; moved = r.moved;
    } catch (e) {
      toStore = source; // no IndexedDB: try inline, a full storage is reported below
    }
    writeEntry(name, toStore, moved, 'ask', prep.variables && prep.variables.length ? { variables: prep.variables } : null);
  }, [saveName, recipe, writeEntry, getGraph]);

  const resolveConflict = (mode) => {
    if (!conflict) return;
    if (mode === 'cancel') {
      if (conflict.moved) deleteAttachments(attachmentIds(conflict.toStore)).catch(() => {});
      setConflict(null);
      setNotice('Not saved');
      return;
    }
    writeEntry(conflict.name, conflict.toStore, conflict.moved, mode, conflict.extra);
  };

  const deleteSaved = useCallback((entry) => {
    try {
      const res = storage.deleteRecipeById(entry.id);
      setConfirmDelete(null);
      refreshSaved();
      if (!res.entry) return;
      // A previous pending undo is final now.
      if (undoTimer.current) clearTimeout(undoTimer.current);
      setUndo((prev) => { if (prev) finaliseUndo(prev); return res; });
      undoTimer.current = setTimeout(() => {
        setUndo((cur) => { if (cur && cur.entry && cur.entry.id === res.entry.id) { finaliseUndo(cur); return null; } return cur; });
      }, UNDO_MS);
      setNotice('');
    } catch (e) { setNotice(`Delete failed: ${e.message}`); }
  }, [refreshSaved, finaliseUndo]);

  const undoDelete = () => {
    if (!undo) return;
    try {
      storage.restoreRecipe(undo.entry, undo.index);
      if (undoTimer.current) clearTimeout(undoTimer.current);
      setNotice(`Restored: ${undo.entry.name}`);
      setUndo(null);
      refreshSaved();
    } catch (e) { setNotice(`Undo failed: ${e.message}`); }
  };

  const renameSaved = useCallback((entry) => {
    const next = typeof window !== 'undefined' && window.prompt ? window.prompt('Rename recipe', entry.name) : null;
    if (next == null || next.trim() === entry.name) return;
    try { storage.renameRecipeById(entry.id, next); refreshSaved(); setNotice(`Renamed to: ${next.trim()}`); }
    catch (e) { setNotice(`Rename failed: ${e.message}`); setCollapsed(false); }
  }, [refreshSaved]);

  return (
    <div className={`recipe-library-panel ${collapsed ? 'collapsed' : ''}`}>
      <div className="recipe-code-header">
        <button className="recipe-step-control" onClick={() => setCollapsed(!collapsed)} title={collapsed ? 'Expand' : 'Collapse'} aria-expanded={!collapsed}>
          {collapsed ? <ChevronRight size={14} /> : <ChevronDown size={14} />}
        </button>
        <Library size={14} />
        <span className="recipe-code-title">Recipe library</span>
        <span className="recipe-code-hint">{presets.length} examples, {saved.length} saved</span>
        <div className="recipe-code-controls">
          <input
            className="recipe-library-nameinput"
            type="text"
            value={saveName}
            onChange={(e) => setSaveName(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter') saveCurrent(); }}
            placeholder="Recipe name"
            aria-label="Name to save the current recipe"
            spellCheck={false}
          />
          <button className="recipe-button save-button" onClick={saveCurrent} disabled={saveDisabled} title={saveDisabled ? 'The graph has branches or parameter wires - a linear recipe would lose them' : 'Save the current recipe to this browser'}>
            <BookmarkPlus size={12} /> Save
          </button>
        </div>
      </div>
      {collapsed && notice && !conflict && (
        <div className="recipe-library-inline-notice" role="status">{notice}</div>
      )}
      {storageInfo && storageInfo.unreadable > 0 && (
        <div className="recipe-library-bar warn" role="alert">
          <span>{storageInfo.corrupt ? 'Saved recipes in this browser could not be read.' : `${storageInfo.unreadable} saved recipe${storageInfo.unreadable === 1 ? '' : 's'} could not be read.`}</span>
          <button className="recipe-button" onClick={exportRaw}>Save</button>
          {confirmDiscard ? (
            <>
              <button className="recipe-button danger" onClick={discardRaw}>Discard</button>
              <button className="recipe-button" onClick={() => setConfirmDiscard(false)}>Keep</button>
            </>
          ) : (
            <button className="recipe-button" onClick={() => setConfirmDiscard(true)}>Discard...</button>
          )}
        </div>
      )}

      {(conflict || undo) && (
        <div className="recipe-library-bar" role="alert">
          {conflict ? (
            <>
              <span>"{conflict.existing.name}" already exists.</span>
              <button className="recipe-button" onClick={() => resolveConflict('replace')}>Replace</button>
              <button className="recipe-button" onClick={() => resolveConflict('keepBoth')}>Keep both</button>
              <button className="recipe-button" onClick={() => resolveConflict('cancel')}>Cancel</button>
            </>
          ) : (
            <>
              <span>Deleted "{undo.entry.name}".</span>
              <button className="recipe-button" onClick={undoDelete}><Undo2 size={12} /> Undo</button>
            </>
          )}
        </div>
      )}

      {!collapsed && (
        <div className="recipe-library-body">
          {notice && <div className="recipe-library-notice" role="status">{notice}</div>}

          <div className="recipe-library-group">
            <div className="recipe-library-group-title">Examples ({presets.length})</div>
            <ul className="recipe-library-list">
              {presets.map((p) => (
                <li key={p.id} className="recipe-library-item">
                  <button className="recipe-library-load" onClick={() => loadPreset(p)} title={p.description}>
                    <Play size={11} />
                    <span className="recipe-library-name">{p.name}</span>
                    <span className="recipe-library-cat">{p.category}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>

          <div className="recipe-library-group">
            <div className="recipe-library-group-title">My recipes ({saved.length})</div>
            {saved.length === 0 ? (
              <div className="recipe-library-empty">No saved recipes yet</div>
            ) : (
              <ul className="recipe-library-list">
                {saved.map((entry) => (
                  <li key={entry.id} className="recipe-library-item">
                    <button className="recipe-library-load" onClick={() => loadSaved(entry)} title={`Load "${entry.name}"`}>
                      <Play size={11} />
                      <span className="recipe-library-name">{entry.name}</span>
                      <span className="recipe-library-cat">{entry.kind === 'graph' && entry.graph ? `graph, ${entry.graph.nodes.length} nodes` : Array.isArray(entry.steps) ? `${entry.steps.length} step(s)` : ''}{entry.secrets ? ' - contains secrets' : ''}</span>
                    </button>
                    {confirmDelete === entry.id ? (
                      <span className="recipe-library-confirm">
                        <span>Delete?</span>
                        <button className="recipe-button danger" onClick={() => deleteSaved(entry)}>Delete</button>
                        <button className="recipe-button" onClick={() => setConfirmDelete(null)}>Keep</button>
                      </span>
                    ) : (
                      <>
                        <button className="recipe-library-icon" onClick={() => renameSaved(entry)} title="Rename" aria-label={`Rename ${entry.name}`}><Pencil size={12} /></button>
                        <button className="recipe-library-icon danger" onClick={() => setConfirmDelete(entry.id)} title="Delete" aria-label={`Delete ${entry.name}`}><Trash2 size={12} /></button>
                      </>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default RecipeLibrary;
