# Shared building blocks

For the engineers adopting them in a view. Plain JS + React, dark theme, square corners, no glows,
type floors (body 0.86rem, mono 0.84rem, uppercase micro-labels 0.78rem). Styles are in
`shared.css` (imported by each component). Everything is exported from `index.js`.

The shell (`src/App.jsx`) keeps every visited view mounted and hides the inactive ones, and wraps each
view in a `ViewContext` with `{ id, tab, active }`. View ids: `workbench`, `substitution`,
`steganography`, `files`, `data`.

## ViewContext helpers (`ViewContext.js`)

| Export | Use |
|---|---|
| `useView()` | `{ id, tab, active }` of the enclosing view |
| `useViewActive()` | `true` while the view is visible. Pause timers, animations, global listeners when `false` |
| `useActiveKeydown(handler, { target, capture, enabled, type })` | `window` keydown listener that only runs while the view is visible. Drop-in for `useEffect(() => { window.addEventListener('keydown', h) ... })` |
| `useActiveInterval(fn, ms, enabled)` | `setInterval` that only ticks while the view is visible |

A hidden view must not react to keys: any `window` / `document` keydown listener in a view should go
through `useActiveKeydown` (or check `useViewActive()`).

## useViewShortcuts (`useViewShortcuts.js`)

Registers the view with the global shortcut registry (`src/lib/shared/shortcuts.js`).

```js
useViewShortcuts({
  search: searchRef,              // ref to the view's search input, or () => element
  run: () => autoSolve(),         // primary action for Ctrl/Cmd+Enter; return false when there is nothing to run
  runLabel: 'Auto-solve',         // shown in the "?" list
  shortcuts: [{ keys: 'F', label: 'Flip the comparison image' }],
});
```

Behavior: `/` focuses `search`, Ctrl/Cmd+Enter calls `run`, `?` opens the shortcut list (global keys
plus the view's `shortcuts`). Keys typed in text fields are ignored except Ctrl/Cmd+Enter and Esc.
If the view handles a key itself and calls `preventDefault()`, the shell leaves it alone.
Without registration the shell falls back to: first visible `input[type=search]` / input whose label or
placeholder contains "search" for `/`; a visible `[data-primary-action]` element, else a button labeled
Run everything / Auto-solve / Analyze / Run / Parse for Ctrl/Cmd+Enter.

## SendToMenu (`SendToMenu.jsx`)

"Send to" menu: Workbench input / Files / Data / Steganography (the current view is left out).

| Prop | Type | Notes |
|---|---|---|
| `getValue` | `() => value \| Promise<value>` | string, Uint8Array, ArrayBuffer, Blob/File, or `{ bytes }` (pipeline bytes value). Called on pick, so large values are not computed up front |
| `value` | value | instead of `getValue` |
| `meta` | `{ name, type, label }` | suggested file name and MIME type |
| `targets` | `string[]` | subset of `workbench`, `files`, `data`, `steganography` |
| `disabled`, `label` (`'Send to'`), `title`, `className`, `onSent(msg)`, `onError(err)` | | |

Keyboard: Enter/Space or ArrowDown opens, arrows/Home/End move, Esc closes and returns focus.
The bus (`src/lib/shared/sendTo.js`) publishes `{ kind: 'text'|'bytes'|'file', text|bytes|file, name, type, source, target, id, at }`;
the shell makes the target view active and passes the message as its `incoming` prop.
Helpers for receivers: `sendText(msg)` (UTF-8 text or null), `sendBytes(msg)`, `sendFile(msg)` (a `File`).

## CopySaveSend (`CopySaveSend.jsx`)

One action group, always in this order and with these labels: **Copy** (confirms "Copied") / **Save** / **Send to**.

| Prop | Type |
|---|---|
| `copy` | `string \| () => string` |
| `save` | `{ name, data, type }`, `data`: string, Uint8Array, Blob or a function returning one |
| `send` | `{ getValue \| value, meta, targets }` |
| `compact` | icon-only Copy / Save (Send to keeps its label) |
| `children` | extra actions after Send to |

Also exported: `CopyButton({ text, label, title, iconOnly })`, `SaveButton({ name, data, type, label, iconOnly })`.

## ResultRow (`ResultRow.jsx`)

Verdict chip + title + one-line observation + actions.

| Prop | Notes |
|---|---|
| `verdict` | any verdict word; normalized by `src/lib/shared/verdict.js` to **High / Medium / Low / Info** (risk) or **Found / Not found / Inconclusive** (detectors). `critical` -> High, `detected` / `hit` / `likely` -> Found, `clean` / `nothing` -> Not found, `possible` / `worth a look` -> Inconclusive |
| `title` | the observation, not a verdict: "Expired 13 h ago", "Imports posix.system (runs a command on load)" |
| `observation` | one more line (ellipsized, full text in the tooltip) |
| `onSelect`, `selectLabel` | the row becomes a button (go to node / offset) |
| `copy`, `save`, `send`, `children` | as in CopySaveSend (compact) |

`VerdictChip({ verdict, title })` is exported for use in tables and headers.

## FileSource (`FileSource.jsx`)

"Open file" button, drop or paste anywhere in the view (the enclosing `[data-view-pane]`), and once
loaded a one-line bar: type, name, size, SHA-256 (click to copy), Replace, Send to, Clear.

| Prop | Notes |
|---|---|
| `file` | `{ name, size, type?, kind?, data?: Blob \| Uint8Array }` or `null`. `kind` overrides the shown type (e.g. `PNG`). SHA-256 is computed from `data` |
| `onFile(file)` | a File was picked, dropped or pasted |
| `onText(text)` | text pasted outside a text field (optional) |
| `onClear()` | shows Clear |
| `progress` | `null`, a fraction 0..1 or `{ loaded, total }` |
| `onCancel()` | Cancel next to the progress bar |
| `send` | `{ getValue, meta }` for Send to (default: `file.data`) |
| `scopeRef` | drop region (default: the view pane) |
| `accept`, `label` (`'Open file'`), `hash` (false = no SHA-256), `extra` (nodes next to the button / in the bar) |
| `children` | shown while no file is loaded (a textarea, an EmptyState ...) |

Drop shows a "Drop to open" overlay over the whole view. Listeners only run while the view is visible.

## Splitter, usePersistedSize, usePaneMaximize, MaximizeButton (`Splitter.jsx`)

```jsx
const [w, setW, resetW] = usePersistedSize('sidebar', 320);       // localStorage "cipher.size.<view>.sidebar"
<Splitter orientation="vertical" value={w} onChange={setW} min={200} max={600} defaultValue={320} label="Resize the sidebar" />
const max = usePaneMaximize();
<section className={max.maximized ? 'sh-maximized' : ''}><header>... <MaximizeButton {...max} label="hex view" /></header></section>
```

Splitter: 6 px handle, `role="separator"`, focusable; arrow keys move by `step` (Shift = x4), Home/End =
min/max, Enter or double-click = `defaultValue`. `orientation="vertical"` is a vertical bar between
side-by-side panes; `horizontal` is a bar between stacked panes. `invert` for a handle that sizes the
pane after it; `scale` maps pixels to your unit. `.sh-maximized` makes a panel fill the window; Esc
restores (only while the view is visible).

## MonoText (`MonoText.jsx`)

Monospace block with ligatures off, a wrap toggle, the byte count and Copy / Save / Send to.

| Prop | Notes |
|---|---|
| `value` | string, or Uint8Array (shown as hex, saved as bytes) |
| `name`, `type` | file name / MIME type for Save and Send to |
| `label`, `wrap` (default true), `maxHeight` (default `24rem`), `actions` (false hides the group), `sendTargets`, `children` | |

## EmptyState (`EmptyState.jsx`)

The action first, then "Try a sample" buttons, then capabilities in a closed `<details>`. No paragraphs
visible by default.

| Prop | Notes |
|---|---|
| `title` | short heading (optional) |
| `action` | the primary control(s) |
| `samples` | `[{ label, onClick, title }]` |
| `capabilities` | `string[]` or a node, inside "What it reads" (`capabilitiesLabel`) |

## ShortcutsOverlay (`ShortcutsOverlay.jsx`)

Rendered once by the shell for `?`. Views do not mount it; they register through `useViewShortcuts`.
