import { useState, useRef, useCallback, useEffect } from 'react';

const LIMIT = 100;
const COALESCE_MS = 700;

// Recipe state with undo / redo. Rapid successive edits (typing in a
// parameter field) are merged into one history entry.
export default function useRecipeHistory(initial = []) {
  const [recipe, setRecipeState] = useState(initial);
  const past = useRef([]);
  const future = useRef([]);
  const lastPush = useRef(0);
  const current = useRef(initial);
  const [, bump] = useState(0);

  const setRecipe = useCallback((next) => {
    const prev = current.current;
    const value = typeof next === 'function' ? next(prev) : next;
    if (value === prev) return;
    let same = false;
    try { same = JSON.stringify(value) === JSON.stringify(prev); } catch { same = false; }
    current.current = value;
    setRecipeState(value);
    if (same) return;
    const now = Date.now();
    if (now - lastPush.current > COALESCE_MS || past.current.length === 0) {
      past.current.push(prev);
      if (past.current.length > LIMIT) past.current.shift();
    }
    lastPush.current = now;
    future.current = [];
    bump((n) => n + 1);
  }, []);

  const undo = useCallback(() => {
    if (!past.current.length) return false;
    const prev = past.current.pop();
    future.current.push(current.current);
    current.current = prev;
    lastPush.current = 0;
    setRecipeState(prev);
    bump((n) => n + 1);
    return true;
  }, []);

  const redo = useCallback(() => {
    if (!future.current.length) return false;
    const next = future.current.pop();
    past.current.push(current.current);
    current.current = next;
    lastPush.current = 0;
    setRecipeState(next);
    bump((n) => n + 1);
    return true;
  }, []);

  return [recipe, setRecipe, { undo, redo, canUndo: past.current.length > 0, canRedo: future.current.length > 0 }];
}

const isTextTarget = (el) => !!el && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName));

// Ctrl/Cmd+Z = undo, Ctrl/Cmd+Shift+Z or Ctrl+Y = redo, while `enabled`.
// Text fields keep their own native undo.
export function useUndoKeys(enabled, undo, redo) {
  useEffect(() => {
    if (!enabled) return undefined;
    const onKey = (e) => {
      if (!(e.ctrlKey || e.metaKey) || e.altKey) return;
      if (isTextTarget(e.target)) return;
      const k = e.key.toLowerCase();
      if (k === 'z' && !e.shiftKey) { e.preventDefault(); undo(); }
      else if ((k === 'z' && e.shiftKey) || k === 'y') { e.preventDefault(); redo(); }
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [enabled, undo, redo]);
}
