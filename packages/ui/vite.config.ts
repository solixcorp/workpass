import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { basename, resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig, type Plugin } from 'vite';

const src = (p: string) => resolve(import.meta.dirname, 'src', p);

/**
 * The package ships three stylesheets:
 *   tokens.css  design tokens only (custom properties, light/dark)
 *   base.css    reset and element defaults
 *   styles.css  tokens + base + every component's CSS — what most apps import
 * Vite extracts the components' CSS Modules into one asset; this prepends tokens and base to it.
 */
function stylesheets(): Plugin {
  return {
    name: 'noon-ui:stylesheets',
    apply: 'build',
    enforce: 'post',
    generateBundle(_, bundle) {
      const tokens = readFileSync(src('styles/tokens.css'), 'utf8');
      const base = readFileSync(src('styles/base.css'), 'utf8');
      this.emitFile({ type: 'asset', fileName: 'tokens.css', source: tokens });
      this.emitFile({ type: 'asset', fileName: 'base.css', source: base });
      const components = Object.values(bundle).find((f) => f.type === 'asset' && f.fileName === 'components.css');
      if (!components || components.type !== 'asset') throw new Error(`components.css was not emitted: ${Object.keys(bundle).filter((k) => k.endsWith('.css')).join(', ')}`);
      delete bundle[components.fileName];
      this.emitFile({ type: 'asset', fileName: 'styles.css', source: `${tokens}\n${base}\n${String(components.source)}` });
    },
  };
}

export default defineConfig({
  plugins: [react(), stylesheets()],
  css: {
    modules: {
      // Readable class names in the built package: noon-Button-btn-1a2b3
      generateScopedName: (local, file) => {
        const name = basename(file).replace(/\.module\.css(\?.*)?$/, '');
        const hash = createHash('sha256').update(`${name}:${local}`).digest('hex').slice(0, 5);
        return `noon-${name}-${local}-${hash}`;
      },
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: true,
    cssCodeSplit: false,
    // Browsers with CSS light-dark(), color-mix() and :has(). Older targets would make the minifier
    // rewrite light-dark() into variables that only exist when it also processes tokens.css.
    target: ['es2022', 'chrome123', 'edge123', 'firefox120', 'safari17.5'],
    cssTarget: ['chrome123', 'edge123', 'firefox120', 'safari17.5'],
    lib: {
      entry: src('index.ts'),
      formats: ['es'],
      cssFileName: 'components',
    },
    rolldownOptions: {
      external: [/^react($|\/)/, /^react-dom($|\/)/],
      output: {
        preserveModules: true,
        preserveModulesRoot: 'src',
        entryFileNames: '[name].js',
      },
    },
  },
});
