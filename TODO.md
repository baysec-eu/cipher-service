# Cipher 0.7.1 - TODO

Stan na 2026-12-10. Na gorze znane bledy, nizej rzeczy odlozone, pogrupowane wg obszaru.
Sekcje obszarow sa spisane przez osoby, ktore dany obszar robily (po angielsku, z plikami i rozmiarem S/M/L).

## Znane bledy i rzeczy niezweryfikowane

### Bledy
- **Substitution: test frazy pada.** `tests/cryptanalysis.test.mjs`: "twoja stara zapierdala" (A-Z keys, Auto) ma byc odczytem 1 lub 2 dla 20 kluczy, najgorszy wynik to 3. Decyzja wlasciciela: poprawic ranking albo zmienic prog na 1-3.
- **Substitution: bledny pierwszy odczyt bez ostrzezenia.** Na zbiorze spoza treningu wzrost z 1.1% do 3.9% po zmianach tabel par / przeplatania jezykow / normalizacji. Poprawka byla w toku przy zamknieciu prac - stan koncowy do potwierdzenia (sekcja Substitution nizej).
- **Substitution: "Too short to be unique" na dlugim tekscie** (154 litery) i polskie odczyty wsrod angielskich wynikow - jak wyzej, do potwierdzenia.
- **Graph: przeciaganie przy 60+ wezlach jest wolne** (53-95 ms na ruch), przewod miedzy bliskimi wezlami robi duzy objazd, zmiany nazwy zmiennej w panelu nie da sie cofnac.
- **Graph: inspektor pokazuje Key Format takze dla klucza ze zmiennej**; przy 1280 px panel Recipe code nachodzi na inspektor.
- **Files: okrojony program w Rust, ktory odwoluje sie do powloki przez literal biblioteki standardowej, nie dostaje zadnej flagi** (fixtures QA: rsget-ref-stdlit-A/B.exe).
- **Testy czasowe deasemblera** (`tests/disasm.test.mjs`) padaja na obciazonej maszynie.

### Zrobione, ale niezweryfikowane
- `vite build` z repo: zgloszone jako dzialajace (start strony 1.2 MB), nie powtorzone niezaleznie. Sprawdzic przed wdrozeniem, takze pod sciezka /cipher/.
- Operacje PGP i postkwantowe na serwerze dev wymagaja jego restartu (zmiana optimizeDeps w vite.config.js). Po restarcie przeklikac cwiczenia z poradnikow postkwantowych.
- Files: limity jako ostrzezenia zrobione w kodzie, nieklikniete w przegladarce: MFT "Show all", kopiowanie hex > 16 MB, SQLite "Scan all", "Compute now". Niezweryfikowane przez QA: szuflada szczegolow i filtry kolumn, skroty w ukrytym widoku, etykieta "Result".
- Artefakty: poprawki awarii SQLite (duze wartosci) i zawieszenia na minidumpie ze wspolna nazwa modulow sa zrobione i przechodza testy; spreparowanego minidumpa nie odtworzono. Fuzzing 2000 mutacji nie zostal dokonczony.
- Steganography: ostatnia zmiana (Save / Send to przy wierszu LSB sweep) i odczyt pliku zapisanego na swiezej stronie do recznego potwierdzenia. "Survives recompression" nie bylo testowane na prawdziwym komunikatorze.
- Powloka: lista w sekcji Shell wymienia trzy bledy (Ctrl/Cmd+Enter w Graph, klawisze w ukrytych widokach, reset zoomu w Graph), ktore pozniej zglosili jako naprawione wlasciciele Graph, Steganography i Files. Potwierdzic w przegladarce i usunac z listy.
- Identify: po ostatniej poprawce (krotki tekst z odstepami) nie powtorzono pelnej oceny na zbiorze testowym.

### Swiadomie poza zakresem
- Odsloniecie wartosci w analizie zrzutow sieciowych (pcap) w widoku Files - zostaje zamaskowane.
- Zakladka tabeli wywolan systemowych - robiona w osobnej sesji.

### Poradniki (baysec.eu)
- Poradnik o narzedziu zostal zastapiony podrecznikiem (free-tool-cipher). Po kazdej zmianie etykiet w interfejsie przejrzec: free-tool-cipher, cipher-for-analysts, binary-malware-analysis, steganography, post-quantum-cryptography.
- Material z przeklikania narzedzia (sciezki klikniec, probki, wyniki) jest trzymany poza repo.
- Podrecznik nie obejmuje: Loop / ForEach, JPEG i hasla w steganografii, ELF / Mach-O / PDF / LNK / e-mail / PCAP w Files, paneli Query / Compare / Export w Data, zakladki Encrypt w Substitution.

## Substitution (spisane przez koordynatora; raport koncowy buildera nie dotarl przed zamknieciem)
- Krotkie frazy: "server is down" nie jest pierwszym odczytem (miejsce 13 w angielskim, 27 w Auto po pelnym przeplataniu), "zmien haslo" i "nie dzwon" poza lista. M-L.
- Pokrycie polskich par slow 0.827 przy celu 0.88 (potrzebny dobor par wg zysku informacyjnego). M.
- Przeplatanie jezykow: tylko odczyty o zblizonym wyniku, najwyzej 3 z drugiego jezyka przy jasno wykrytym jezyku; bez przeplatania przy wskazowkach. S-M.
- Kalibracja ostrzezenia o niejednoznacznosci (cel: <= 1% blednych bez ostrzezenia, <= 25% ostrzezen na poprawnych). M.
- Zuzycie pamieci 470-510 MB w Node przy limicie 400 MB - zmierzyc w workerze przegladarki. S-M.
- Normalizacja miedzy jezykami zalezna od dlugosci tekstu, uzupelnianie niewidzianych liter klucza, strumieniowanie czesciowych odczytow homofonicznych. M.
- Solver nie sprawdza limitu czasu wewnatrz dokladnego przeszukiwania slow (jeden krok do ok. 6 s) - blokuje tor "rozstrzygnij przez rozwiazanie" w Identify. S-M.

## Workbench i silnik


Owner: the workbench data-path builder (pipeline, execution worker, Input / Output panels).
Sizes: S = under half a day, M = 1-2 days, L = more.

### Known bugs NOT fixed

1. Tests share the dev server's Vite optimizer cache (environment bug, not product)
   - Repro: run several tests/*.test.mjs that call `createServer(...)` with the repo config while the dev server on :3000 runs; open an op whose module loads lazily in the worker (e.g. PGP Encrypt) -> "504 Outdated Optimize Dep" / "could not load the PGP tools".
   - Expected: tests never touch the dev server's node_modules/.vite.
   - Actual: most tests use the default cacheDir. Fixed for tests/pipeline.test.mjs, tests/workerSafety.test.mjs and scripts/gen-op-catalog.mjs (own cacheDir, optimizeDeps.noDiscovery); vite.config.js optimizeDeps.entries now pre-bundles worker deps. The other tests still use the default.
   - Where: every `createServer(` in tests/*.test.mjs. Size S.

2. tests/disasm.test.mjs time-budget checks fail under load
   - Repro: run the whole suite while other tests run in parallel -> "1 MB .text under 5 s" / "gopls: listing built in under 3 s" fail with 5-6 s.
   - Expected: pass on an idle machine (they do). Not a logic failure; the budgets are tight. Where: tests/disasm.test.mjs. Size S.

### Not done / ideas

1. Split the execution worker by category (finish). First download is 1.94 MB raw / 0.64 MB gzip; index.js still statically imports many small op modules. Where: src/lib/index.js top imports; pattern in src/lib/lazyModule.js (already used for cryptanalysis, PGP, query, binary, forensics, stego, post-quantum) and src/lib/extensionOps.js. Converting is safe when each imported name is only called inside op funcs. Size M.

2. Chunked streaming for very large files. AES-CTR/CBC/GCM and gzip on bytes use one WebCrypto call / native CompressionStream (src/lib/pipeline/pipeline.js aesLargeBytes, gzipLarge); peak memory 2-3x input. CTR and CBC can be chunked; GCM cannot in WebCrypto. Node timings (300 MB round trip): AES-CTR 1.3-1.8 s, AES-GCM 1.0-1.2 s, gzip 7-8 s. Size M.

3. Step notes in the UI. Engine done: src/lib/pipeline/stepNotes.js stepNote(text); results carry r.steps[i].notes (and r.notes with the path); runStepWithVariables returns notes. Linear shows them in the run status line, not on the step card; Graph does not show them on the node (Graph engineer). The parameters' Auto key reading (src/lib/crypto/paramBytes.js readField onReading) could call stepNote (parameters engineer). Size S each.

4. Linear read-only lock for branched graphs: check with the Graph engineer whether Linear can show the main chain editable now that the Graph keeps the full model. Where: src/App.jsx linearLocked / graphShape. Size S-M.

5. Identify chip hand-overs owned by others: Substitution view has no input hand-over (App.jsx onIdentifySuggest copies the text to the clipboard; SubstitutionSolver.jsx needs an `incoming` prop); Data view should honour `incoming.viewer` (StructuredViewer.jsx); Graph Input node chip (Graph engineer). Size S each.

6. Files view: show the disassembler fallback in the listing header (BinaryAnalysis, not workbench). Size S.

7. 106 JS chunks are emitted for both the page and the worker builds (shared modules). Packs and WASM are no longer duplicated. Size S/M if worth it.

8. Inner fetches inside a lazily loaded module (e.g. the WinAPI pack inside winapiOps) report their own message on failure; only the module load itself is translated (src/lib/lazyLoad.js explainImportError). Size S.

## Parametry i operacje


### Known bugs NOT fixed (in other areas, routed)

- **Pipeline stops on ambiguous typed ciphertext** (data path) - repro: AES Decrypt (CTR, Ciphertext format left on its default) with a typed ciphertext that is valid hex and valid Base64 of a fitting length; also AES Key Unwrap with hex-alphabet input. Expected: the op picks the plausible reading (it does: `autoChoice` in `src/lib/crypto/paramBytes.js`). Actual: `src/lib/pipeline/pipeline.js` throws first ("valid as both hex and Base64" ~line 1210, "reads as both hex and Base64" ~1227 / ~1289); `tests/pipeline.test.mjs` ~515 still expects the old error. - S
- **Graph inspector shows the format selector for a `$name` value** (Graph) - repro: Graph, AES Encrypt node, Key = `$var1` via the `$` menu. Expected: Key Format hidden (Linear hides it). Actual: Key Format still listed. `src/components/CircuitCanvas.jsx` inspector. - S
- **Graph at 1280 px: Recipe code panel overlaps the node inspector** (Graph / layout). - S
- **winCapabilities: 5 failing checks** (Files). `tests/winCapabilities.test.mjs`.
- **cryptanalysis: 1 failing ranking check** ("twoja stara zapierdala" dictionary search, worst rank 3 over 20 keys; other runs failed different solver checks) - the solver is randomised; not in the parameters area. `tests/cryptanalysis.test.mjs`, `src/lib/analysis/cryptanalysis.js`.

### Not done / ideas

1. **Status-line note for the Auto reading** - the step status line should also say "key read as 16 bytes of hex" (the field already shows it with one-click alternatives). Ops have no note channel; the pipeline must emit it or ops return `{ value, notes }`. `src/lib/pipeline/pipeline.js`, `src/lib/crypto/paramBytes.js` - M
2. **RSA OAEP SHA-1 fallback note** - say "decrypted with OAEP SHA-1 (openssl default)"; needs item 1. `src/lib/cipher/sigVariants.js` - S
3. **Graph: share-link lock toggle on nodes** - pass `userSecret` / `onToggleSecret` to the inspector ParamField. `src/components/CircuitCanvas.jsx` - S
4. **Graph inspector field order and "More options"** - reuse `displayOrder` / `isAdvanced` from `src/components/Recipe.jsx`. - S/M
5. **Empty decrypt result note for legacy ciphers** - an encrypted empty message (one block of valid padding) decrypts to empty without a note; add "decrypted to an empty message" (needs item 1). `src/lib/cipher/blockciphers/legacy.js` - S
6. **Verify password hash: yescrypt and descrypt** - reported as unsupported. `src/lib/passwordCracking/verifyPasswordHash.js` - M
7. **Computed variables: summary on the `$name` chip** - App passes `summary` only for panel variables. `src/App.jsx` `variablesCtx` - S
8. **des_crypt fast path has no reference test** (OpenSSL 3 dropped `passwd -crypt`). `src/lib/hashing/hashDesCrypt.js` - S
9. **TLD list duplicated** - `src/lib/util/tlds.js` (new) copies the private list in `src/lib/binary/iocScan.js`; make iocScan import it. - S

## Graph


Repo: `platform/baysec-website/steganer/cipher-service`. Sizes: S = under half a day, M = 1-2 days, L = 3+ days.

State when this was written: Linear and Graph load on :3000 with no console errors at 1500x950 and 1280x720. Tests: uifix 269/269, graph 46/46, sequence 23/23. graph-e2e was 28/28 at both sizes on its last run; the Stage B e2e was 25/25 at 1500x950 and 36/36 at 1280x720 (with the bug checks added at wrap-up).

### Known bugs NOT fixed

1. **Dragging is slow on large graphs** (M, see "Not done" for the redesign).
   - Repro: Linear, apply a recipe of 60 or 150 steps, open Graph, drag a node.
   - Expected: about 16 ms per pointer move.
   - Actual (headless Chromium, 1500x950): 27 nodes about 19 ms, 62 nodes 53-72 ms, 152 nodes 65-95 ms per move.
   - Where: `src/components/CircuitCanvas.jsx`. `handleMouseMove` calls `setNodes` on every move, which re-renders every node. `wireLanes()` and `getConnectionGeometry()` re-route every wire (obstacle checks against every node) on each render.
   - Tried: a bounding-box pre-filter in `hitsAnyNode` (kept, small gain). Caching the geometry of wires not attached to the dragged node gave no measurable gain and was reverted.

2. **A routed wire between nodes that sit close together draws a large rectangle** (S/M).
   - Repro: at 1280x720, a fresh Graph has Input and Output about 70 px apart. Double-click to add a node between them: the Input -> Output wire detours below both nodes as a box.
   - Expected: a short S-curve, or a tidy detour.
   - Where: `getConnectionGeometry` / `clearVerticalX` / `clearHorizontalY` in CircuitCanvas.jsx. The routed path uses a channel below the row even when a small vertical shift would do.

3. **Narrow-width Inspector drawer covers about 40% of the canvas** (S).
   - Repro: below 1300 px wide, click a node.
   - Mitigations already in: it opens only on an explicit click / Enter, the selected node is panned to stay left of it, and Esc closes it.
   - Expected: the drawer stays usable without hiding much of the graph (bottom dock, or narrower and resizable).
   - Where: CircuitCanvas.jsx (`inspectOpen`, the render block at the end of the component) and `.graph-inspector-overlay` in `src/components/GraphInspector.css`.

4. **Panel variable rename is not undoable** (S).
   - Repro: rename `$k` to `$key` in the Variables panel, press Ctrl+Z.
   - Actual: the recipe or graph references go back, but the panel row keeps the new name.
   - Where: `renameVariable` in `src/App.jsx` (`setPanelVars` has no history).

### Not done / ideas

#### Stage C (approved, not started)

| What | Why | Where | Size |
|---|---|---|---|
| Box select (Shift+drag), Shift+click toggle, Ctrl/Cmd+A, multi-move, multi-delete with chain reconnect | Editing several nodes at once | CircuitCanvas.jsx: selection state, `handleCanvasMouseDown` / `handleMouseMove` / `handleMouseUp`, keyboard handler. New pure fn `removeNodesReconnect` in `src/lib/graphModel.js` | M |
| Copy / paste: in-app clipboard with full values; system clipboard structure only (`structuralNodes(stripGraphSecrets(...))`); paste at the cursor with new ids | Reuse parts of a graph | CircuitCanvas.jsx keys (Ctrl+C/X/V), graphModel `copySelection` / `pasteClip` / `parseClip` | M |
| Per-node run state (ok + ms / cached / error / skipped / needs) and a result cache keyed by op id + resolved params + input hash + referenced variables; a change re-runs only what it affects | Speed on heavy ops; shows what ran | `executeCircuit` in CircuitCanvas.jsx; `executeGraph` in `src/lib/circuit.js` (timings); `makeCachedApply` in graphModel. Property test: cached == uncached, byte-exact, over random edits | M |
| Bypass (B / Inspector toggle, `node.bypass`): input passes through; graphToRecipe skips the node; `analyzeGraphShape` treats it as graph-only | Quick A/B of a step | circuit.js (operation branch), recipes.js `graphToRecipe`, graphSecrets `NODE_FIELDS` | S |
| Layered left-to-right layout for branched graphs (longest-path layers, barycentre ordering, sinks last); chains keep the snake wrap. No dagre needed. Budget: crossings <= 1 on the 3 sample graphs | Wire bus and crossings on branched graphs | graphModel `layoutNodes` + new `layeredLayout`; CircuitCanvas `autoLayout` and the auto-flow effect | M |
| Wire routing: routed wires are computed twice (first pass, then with lanes); fix the box detour (bug 2) | Speed and readability | `wireLanes` / `getConnectionGeometry` in CircuitCanvas.jsx | M |
| Loops in Graph: "Loop" / "For each" in operation search create a loop group node; inner steps edited in the Inspector (mode, times / delimiter / join, step list with add / reorder / remove / params) | Loops are Linear-only today | `createNode` (via `makeLoopNode` + `makeLoopStep`), `src/components/GraphInspector.jsx` (loop editor), `src/components/OperationSidebar.jsx` (flow entries), App `addToRecipe` (Linear side) | L |
| Save selection as recipe (linear chain -> library); "Save selection" (.json) for branched selections with the secrets prompt | Reuse | CircuitCanvas selection bar; graphModel `selectionAsChain`; `RecipeStorage.saveRecipeEntry` | S |

#### Stage D (approved, not started)

| What | Where | Size |
|---|---|---|
| Resizable / maximisable panels with sizes remembered per view: sidebar, recipe column, Inspector, Variables, Input, Output, value view, sinks strip, library, code. Keyboard splitters, maximise / Esc restore, reset layout. Use `Splitter` / `usePersistedSize` / `usePaneMaximize` from `src/components/shared/` | App.jsx, `src/components/GraphLayout.css`, `src/components/PipelineIO.css` | L |
| Expandable / resizable nodes; expand all / collapse all (single-node expand already exists in the Inspector header) | CircuitCanvas.jsx (`expandedNodes`), CircuitCanvas.css | M |
| Fields auto-grow plus drag handle; large editor overlay with format control for key / IV / data fields | ParamField.jsx (parameters builder) + GraphInspector | M |
| Node previews expand to the value view (click a preview -> Inspector value view maximised) | CircuitCanvas node preview, GraphInspector `ValueView` | S |
| Inspector / Variables dock right or bottom (also in Linear) | App.jsx, GraphLayout.css | M |
| Verify at 1280x720 and 1000x800; screenshots: maximised Output, maximised key field editor, Variables docked bottom | e2e | S |

#### Other open items

| What | Why | Where | Size |
|---|---|---|---|
| Drag performance redesign: memoised node components (`React.memo` keyed on node + result + selection), re-route only the moved node's wires and those crossing its old / new box, route-once wire geometry, then culling | Bug 1 | CircuitCanvas.jsx; the proposal's Tier III (reducer + renderer split, optional @xyflow/react spike) | L |
| "More options" from the parameters builder in the Inspector: today the Inspector shows every parameter in full | Long forms on ops with many options | GraphInspector `renderParams` -> `renderParamRow` in CircuitCanvas.jsx, ParamField | S |
| Per-field share-link toggle on graph nodes (exclude this value from link / export, like the Linear step field toggle) | Parity with Linear | Inspector param rows (ParamField `onToggleSecret` is wired for nodes; share link / graph export do not offer a per-field choice for graph-only nodes) | S |
| Step notes on nodes (`r.steps[i].notes` from the data-path engine) | Engine notes are visible in Linear only | CircuitCanvas node body, under the preview; field name still to be confirmed by the data-path engineer | S |
| Proposal test plan items not automated: the 12 Playwright scenarios with budgets (actions / overlaps / fonts / hit targets / wire crossings) as one suite; perf budgets at 25 / 60 / 150 nodes in CI | Regression safety | e2e scripts live outside the repo; move them under `tests/e2e/` when the repo gets a Playwright setup | M |
| Wire selection shows the value in the Inspector, but keyboard focus on wires is off (tabIndex -1) | Keyboard parity | CircuitCanvas wire `<g>` | S |
| Panel "+ Variable" does not create a node (by decision); rows have a "place as node" button and drag-to-canvas instead | - | VariablesPanel.jsx | - |

## Identify


Shipped: `src/lib/analysis/identify/` (fast answer: calibrated classical-cipher model, direct-key rules, short-spaced-text cap, recursive layers, crypto / hash / format structure head), `src/components/IdentifyChip.jsx`, the `detect_input` Identify block, `identifyBanner()` used by the Substitution view. Tests: `tests/identify.test.mjs` 72/72, `tests/detect.test.mjs` 43/43. Engine about 78 KB gzip (word lists and word-pattern tables 34 KB of that, model 13.6 KB).

### Known bugs NOT fixed

- **Held-out numbers not re-measured after the last fix.** What: after the guide fix (cap rule now also fires when a polyalphabetic / digraphic / fractionating class is merely top on short spaced text), the full evaluation was not re-run. Last measured (before that fix): top-1 80.66%, top-3 96.21%, ECE 0.0146 (original model before the short-text rules: 81.60% / 96.21% / 0.0100). Expected: a small further drop in periodic / autokey top-1 at 20-50 spaced letters, in exchange for no mono text ranked behind them. Where: `scripts/identify/eval.mjs <corpus> <cryptoSamples> <out.json> 60`. Size: S.
- **Short spaced Vigenere / autokey shown as "uncertain, monoalphabetic first".** Repro: any 20-67 letter spaced Vigenere text whose words do not look random (word-pattern LLR > 0). Expected: periodic. Actual: monoalphabetic at 0.30, periodic below it, verdict uncertain. That is the cap rule as specified (the statistics cannot separate the two under ~80 letters). Measured on 200-sample cells: Vigenere correct 47/200 (EN, 20 letters) to 100/200 (PL, 67 letters); confident-wrong (p > 0.5) halved versus before. The fix is the refine stage below. Where: `classical.js` (cap block). Size: see refine.
- **The guide case `RTH WAYYHH ZD DRZXX UJLP.`** ranked "Autokey 44%" first. Fixed (monoalphabetic first, uncertain) and in the tests; listed only so the guide text can be updated.

### Not done / ideas

- **Decide-by-solving refine stage (shelved, not in the repo).** What: for 8-120 letter classical texts where the fast answer is uncertain, solve every family (shift / Atbash / affine; Vigenere / Beaufort / Gronsfeld by coordinate ascent for key length up to 8; rail fence / columnar (up to 6 columns) / reversal for unspaced text; monoalphabetic with a fast pattern search plus the Substitution solver), score every plaintext with one language model (letter pairs plus frequent words) minus the key's description length, and decide with a margin. It was a two-phase API (`identifyRefine(input, first, { signal, budgetMs })`), wired through the worker, the chip and the banner. Why shelved: the 4 s budget is not respected. One step of the Substitution solver (`solveCryptogramSteps`) runs uninterrupted for up to ~6 s and ignores `deadline` inside it; per-sample time measured median 4.4-5.2 s, p95 6.6-36 s (machine heavily loaded). The penalty weights were also not yet calibrated: with w_mono = 0.4 or 0.6, monoalphabetic was 90-100% right at 20-35 letters (n = 20 per cell, EN), but too many Vigenere texts were then "solved" as monoalphabetic (refined answers at p ~0.99 right only 65-85%); w_mono = 1 was fully reliable but solved fewer texts. Where: copy in the scratch folder `impl/identify/refine-shelved/` (refine.js, index/worker/client/chip versions, refine-data.mjs, calibrate-refine.mjs, tests). Needs: (1) from the Substitution owner, a bounded entry point: honour `deadline` inside the exact word search, expose `exactBudget`, or a `solveShort(text, { language, models, maxMs })` returning top readings with word-model scores; (2) the calibration run (val / test record scripts exist); (3) the eval table (spaced 15-80 and unspaced 20-80 letters, EN / PL, mono vs Vigenere). Size: L.
- **Periodic vs autokey vs random letters under ~100 letters.** What: these are the main confusions of the classical head (confusion matrix: periodic -> autokey 55-70, autokey -> random 59-72 of 600). Why: all three flatten letter frequencies, and the periodicity needs enough letters per column. Where: features / model. Idea: autokey-specific statistics (the key-stream-is-plaintext test), or the solving stage. Size: M.
- **Bifid / fractionated Morse vs digraphic.** What: 93-98 of 600 fractionating samples are called digraphic. Why: both mix letter pairs. Where: features (period-dependent bifid statistics). Size: M.
- **bzip2 and brotli layers.** What: the recursive layer head does not try them (raw DEFLATE was dropped on purpose because of false positives; there is no catalogue op for it). Where: `layers.js` DECODERS (brotli via `src/lib/compress/brotli.js`; bzip2 needs a decoder). Size: S (brotli) / M (bzip2).
- **Engine size 78 KB gzip.** What: the frequent-word and word-pattern tables (34 KB gzip) could be trimmed (patterns with count >= 20) or quantised, and the model (13.6 KB) quantised to 8 bit (about 4 KB). Where: `scripts/identify/build-tables.mjs`, `train.mjs`. Size: S.
- **opCatalog was stale** against `src/lib/index.js` because of other engineers' edits; regenerate with `node scripts/gen-op-catalog.mjs` once index.js settles. Size: S.

## Steganography


Repo: `platform/baysec-website/steganer/cipher-service`. Sizes: S < half a day, M 1-2 days, L more.

### Detection and verdicts

- **Accounting pass for more container types** - GIF (blocks, comments, application extensions), SVG (`data:` URIs), WebM/MKV beyond attachments, HEIC/AVIF item boxes, OOXML/ODF embedded media. Why: every new clean corpus found false flags until the format's own declared structure was accounted for. Where: `src/lib/stegformats/accounted.js` (`otherAccounted`, `accountedRole` with per-range `allow`). M.
- **Undeclared-bytes threshold vs. small appended payloads** - 500 random bytes after a PNG end are "Nothing" (threshold 1 KB at 7.5 bits/byte in `UNDECLARED_MIN`). Why: smaller encrypted blobs are missed; lowering it needs a clean-corpus recalibration. Where: `src/lib/stegformats/verdict.js`. S.
- **DTMF with 3 digits** stays Worth a look; 4+ digits = Hit (decoded-signal). Revisit with more clean speech/music. Where: `src/components/StegoRegistry.js` (audioQuick `evOf`, `wholeAudio`). S.
- **Piet**: only codel structure is checked (statistic). Running the program and mapping a clean run to decoded-signal was not done. Where: `stegformats/pixelReport.js` `pxPiet`, registry `pxPiet`. S.
- **Spectrogram text** (e.g. FLAG drawn in the side channel) is not recognised automatically; only a one-click "Spectrogram" button exists in the results drawer. Where: `StegoReport.jsx`, `StegoAnalysisAudio.jsx`. M (OCR-free heuristics) / L (recognition).
- **Plausibility "not checked" list** (residual): plain text in legitimate text fields (comments, tags, XMP, ICC text tags, Photoshop names, many small hex text frames), XML whitespace channels, PNG row-filter choices, unused palette entries, cue/loop point values, single private objects under 4 KB. Where: `structureAudit.js` / `structureChecks.js` (`RESIDUAL_LIMITS`). M each.
- **Residual detection limits (measured, shown in "How to read this")**: +-1 (LSB matching) below full capacity and content-adaptive embedding in lossless images; graph-based exchange (Steghide) below near-full capacity, matrix encoding (F5), content-adaptive DCT and small payloads in JPEG. L.

### Embed

- **v4 DCT/DWT channel changes**: data tiles change channels by up to |dY| + 8 levels (QA measured 16-30 at the recommended fill, up to 34 at maximum). A per-channel cap in data tiles would cost capacity; decide and measure. Where: `src/lib/steganography/clipAware.js` (`alloc`, `makeLumaCodec`). M.
- **Output growth on flat images** (cartoon 15 KB -> 50 KB at recommended, ~200 KB at max): only shown, not reduced. Where: `stegformats/pngWrite.js`, embedders. M.
- **Capacity check on very large images**: lsb_enhanced / adaptive / spread spectrum exceed the 20 s budget on 2400x1600 and finish in the background (3 min refine). Spread spectrum is limited to 2 MP. Where: `stegformats/capacity.js` `verifiedCapacity`. M.

### Performance

- **One file copy per analyser job**: jobs now post the File handle, but each worker still reads its own 300 MB copy; peak memory unchanged (~2.1 GB on a 300 MB WAV). Shared memory (SharedArrayBuffer needs COOP/COEP headers) or one long-lived byte worker would fix it. Where: `StegoReport.jsx` (`inputFor`, `makePool`), `stego.worker.js`, `stegoBytesClient.js`. M.
- **Whole-file audio scan on tonal audio**: about 11 s per 150 s of tonal audio (detectors run per 10 s chunk). Where: `stegformats/audioStream.js`. M.
- **Cancel latency on 300 MB files**: a few seconds while the page posts/reads the file. S.

### UI / shell

- **ResultRow / VerdictChip adoption**: rows still use the view's own chip (same words: Hit / Worth a look / Nothing). Where: `StegoReport.jsx`, `StegoShared.jsx` `Verdict`. S.
- **Label unification table**: main labels done (Open file, Replace, Save, Run everything, Run all, Analyze, Color, Normalize, Canceled); a full pass over long help texts and tooltips was not done. Where: `src/components/Stego*.jsx`, `MediaSteganography.jsx`. S.
- **Progressive capacity text**: "at least N" appears from the first probe; on large carriers the steps between probes can take tens of seconds. Where: `capacity.js` progress calls. S.
- **Copy / Save / Send to** exists on report rows with an artefact and carved rows; analysers whose result has no artefact (e.g. some audio decodes) have none. Where: `StegoRegistry.js` (`artefact` per analyser). S.

### QA round 7 items not done

- Accounting for further container types (see above).
- 12x byte copies per run (memory part, see above).
- Spectrogram automatic recognition (not required; button only).

## Files


Owner of this list: the Files view (src/components/BinaryAnalysis.jsx, src/components/binary/, src/components/binary/lib/, and the shared severity code in src/lib/binary/capSeverity.js, runtimeProof.js, winCapabilities.js).

### Known bugs NOT fixed

1. **A stripped Rust program that routes its shell string through std's own literal gets no "unverified" row**
   - Repro: QA fixtures rsget-ref-stdlit-A.exe and rsget-ref-stdlit-B.exe (kept outside the repo).
   - Expected: INFO "<rule>: explained by the Rust standard library, unverified". Actual: no row; the shell+socket rule reads as runtime only.
   - Why: an unnamed reference counts as runtime code when it loads one of std's own shell literals (`cmd.exe /e:ON /v:OFF /d /c "`, `exe\cmd.exe\\.\NUL`) from a function that also loads std panic records (capSeverity.js `isStdShellLiteral` / `summarizeXrefs`, runtimeProof.js `stdPanicRefsByFunction`). A program that reuses std's literal satisfies both.
   - Fix idea: also require that the referencing function lies outside the program's own code range (program crate functions sit before libstd in rustc-linked images), or flag any std-literal reference from a function whose panic records include a non-std (`src/...`) path. Size M.

2. **Forged panic-location records demote the socket+shell pattern to INFO** (accepted residual, QA round 6)
   - Where: runtimeProof.js `panicLocations` accepts at least 8 well-formed (ptr, len, line, col) records pointing at `.rs` paths as Rust evidence. Someone can write such records into .rdata of a C program.
   - Fix idea: require that code loads the records (lea into the records from executable sections), not only that they exist. Size M.

### Not done / ideas / residual limits

1. **Limits implemented but never clicked in the browser** (no fixture here triggers them)
   - MFT table "Show all" past 500,000 rows (ForensicViews.jsx OpReport + forensicView.js `mft_parse`, `__allRows`). Size S.
   - Hex copy over 16 MB: warning with Continue / Save as file / Cancel (HexView.jsx `bigCopy`). Size S.
   - SQLite IOC "Scan all" after the 5 s cell-scan budget (core.js `perCellIocs`, analyzers.jsx Iocs warning, `cx.scanAllCells`). Size S.
   - "Compute now" for cross-references over their time budget (BinaryAnalysis.jsx `computeXrefs`, worker command `winCapsFull`). Size S.
   - Archive entries over 64 MB: "Identify" button (`cx.identifyEntry`). Size S.
   - Raw tab over 32 MB: Continue. Size S.

2. **"Medium risk" next to "medium signal" on the Capabilities tab**
   - Sequence cards show the risk chip (one level for the findings list, the tab and the PE capabilities report); group cards still show the rule's prevalence signal ("medium signal"). Two words for two different measures on one tab can read as a contradiction.
   - Where: views.jsx `CapCard` / `SigChip`. Idea: show the risk on every card that has one (`sev.risk`), and the prevalence as "seen in N% of benign files" in the tooltip only. Size S.

3. **QA round 7 claims never verified by QA** (verified only by the builder)
   - "Result" label in driver triage / API hashing / packer reports (apiHash.js, driverTriage.js, packerDetect.js; JSON field `result`). Size S.
   - EVTX Provider column cut in the middle at 1000 px (ForensicViews.jsx `EvtxView`, ui.jsx `MidCell`). Size S.
   - Row detail drawer and per-column filters staying in sync when the table re-sorts or the filter hides the picked row (ui.jsx `DataTable` `detail`, `columnFilters`). Size S.
   - Key handlers and timers while the Files view is hidden (DisasmView.jsx focus-mode Esc via `useActiveKeydown`, analyzers.jsx `SlowScan` via `useActiveInterval`, skip-link host mounted only while visible). Size S.

4. **Whole-file indicator scan on large text-heavy files**
   - big.sqlite (3.3 MB, 50,001 rows): the per-cell scan was fixed (chunked, 5 s budget, 118 s -> 3.5 s), but the whole-file `extractIocs` still takes about 2.8 s and grows faster than linear with the number of indicators. It runs in the worker, so the page stays responsive.
   - Where: src/lib/binary/iocScan.js `extractIocs` (dedup / occurrence bookkeeping). Idea: chunk the input there too, or merge per chunk with a map. Size M.

5. **Disassembly "References" for a string with many references**
   - The list of references renders under the Strings table; the Disassembly view has no list of its own for string references (it has one for API callers). Idea: a references panel inside DisasmView fed by the same data. Size M.

6. **Go 1.16 function-table format** (magic 0xfffffffa) has the same name-resolution check as later versions but was never tested on a real 1.16 sample (runtimeProof.js `pclntabAt`). Size S.

## Shell i widok Data


Owner of this list: shell (src/App.jsx view switching, src/components/shared/, src/lib/shared/) and the Data view (src/components/StructuredViewer.jsx, src/components/structured/).

### Known bugs NOT fixed

1. **Ctrl/Cmd+Enter does nothing in Graph mode**
   - Repro: Workbench - Graph, build a graph, press Ctrl/Cmd+Enter.
   - Expected: the graph runs. Actual: nothing happens.
   - Where: CircuitCanvas exposes no `run` on `apiRef.current` (src/components/CircuitCanvas.jsx, line ~673). The shell's `registerView('workbench', { run })` in src/App.jsx returns false for Graph mode.
   - Fix: expose `run: () => executeRef.current()` on `apiRef`, then call it from the shell's run function. Size S.

2. **Hidden views still react to some global keys and timers**
   - Repro: open Steganography with an image loaded, switch to Data, press Left/Right with focus on the page body.
   - Expected: nothing happens. Actual: the hidden Steganography view steps bit planes and calls preventDefault.
   - Where:
     - StegoAnalysisImage.jsx:~374 (arrow keys)
     - StegoImageViewer.jsx:~152 (F key)
     - StegoReport.jsx:~299 (Esc)
     - binary/DisasmView.jsx:~56 (Esc in focus mode)
     - binary/analyzers.jsx:~453 (1 s tick)
   - Fix: switch these to `useActiveKeydown` / `useActiveInterval` from src/components/shared/ViewContext.js (the view owners must do this). Size S.

3. **Graph pan/zoom resets after visiting another view**
   - Repro: Graph, pan/zoom, open Files, come back to Graph.
   - Expected: same viewport. Actual: the graph is refit; its content is kept.
   - Where: src/App.jsx renders CircuitCanvas only while Workbench is visible (`isOn('encoder') &&`), because its document keydown handlers (CircuitCanvas.jsx:~106, ~727) would act from other views.
   - Fix: gate those handlers with `useActiveKeydown`, then drop the guard. Size S.

### Not done / ideas

- **Workbench Output "Send to" menu (incl. Substitution):** not mounted. Where: PipelineIO.jsx OutputPanel, add `<SendToMenu getValue={() => value} />` next to Copy / Save (workbench owner). Size S.
- **Steganography receiving side:** the view gets `incoming={ file, name, type, at }` from the shell but ignores it. Where: MediaSteganography.jsx, add an effect that loads `incoming.file` as the carrier, keyed on `incoming.at`. Size S.
- **Send to menus not mounted in the other views:**
  - Files: hex selection, strings, embedded objects.
  - Steganography: hit rows (carved files, decoded text), with ResultRow.
  - Substitution: plaintext, with CopySaveSend.
  - Mounting instructions are in src/components/shared/README.md and in the shell report. Size M (across 3 views).
- **Label consistency table (Open file / Save / Cancel / Analyze / US spelling / verdict words) not applied in the other views.** Where: the table in the shell report, about 45 US-spelling fixes plus the Download -> Save and Stop -> Cancel renames. Size M.
- **Severity chips in Files are still CSS-uppercase (HIGH):** Where: BinaryAnalysis.css `.fa-sev`; use `<VerdictChip>`. Size S.
- **Decoder library wording:** "Raise opts.limits...", "keys hidden, enable the show-keys parameter" (kerberos.js) are rewritten only in the Data view UI (structured/observations.js, `showKeys: true`). Where: src/lib/viewers/common.js:415-417, textFormats.js:429, registry.js:175, kerberos.js:378-449. Fix at the source if the CLI shows them too. Size S.
- **Data view Text pane** still uses its own TextPane rather than shared MonoText (no wrap toggle / byte count there). Size S.
- **Size limit banner** offers "N MB unpacked", but a hit can come from the ratio limit (e.g. "ratio 1027:1"). The control scales the ratio too, but the label does not say so. Where: structured/observations.js `limitOptions`. Size S.
- **Shortcut overlay** shows "Alt+Left" for Back on Apple too (should be Cmd+[). Where: src/lib/shared/shortcuts.js `keyLabel`. Size S.
- **SendToMenu errors** (e.g. sending binary bytes to Substitution) are only logged to the console unless the caller passes `onError`. A short inline message would be better. Where: src/components/shared/SendToMenu.jsx `pick`. Size S.
