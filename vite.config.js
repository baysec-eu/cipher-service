import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import pkg from "./package.json"

export default defineConfig({
  // Relative asset URLs: the build works at a domain root and under a sub-path.
  base: './',
  plugins: [react()],
  server: {
    port: 3000
  },
  define: {
    // `global` is provided at runtime by src/polyfills.js (a define would
    // also rewrite the word inside strings).
    __APP_VERSION__: JSON.stringify(pkg.version),
  },
  worker: {
    // Workers use dynamic imports (code splitting), so they build as ES modules.
    format: 'es',
    rollupOptions: {
      output: {
        // Distinct names: a worker chunk emitted with the same file name as a
        // page chunk breaks the build's import analysis.
        entryFileNames: 'assets/worker-[name]-[hash].js',
        chunkFileNames: 'assets/w-[name]-[hash].js',
        // Assets (language packs, WASM) keep the page's naming: the same
        // content gets the same file name, so page and workers share one copy.
        assetFileNames: 'assets/[name]-[hash][extname]',
      },
    },
  },
  optimizeDeps: {
    include: ['react', 'react-dom'],
    // Dev server: scan the worker and every lazily loaded operation module up
    // front, so their dependencies are pre-bundled before first use (otherwise
    // a worker's first dynamic import can hit "504 Outdated Optimize Dep").
    entries: ['index.html', 'src/lib/pipeline/runWorker.js', 'src/lib/extensionModules.js'],
  }
})