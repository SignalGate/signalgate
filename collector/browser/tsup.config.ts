import { defineConfig } from 'tsup';

// One entry, three builds:
//   dist/index.mjs       ESM, for bundlers (npm @signalgate/oss-browser)
//   dist/index.js        CommonJS
//   dist/index.iife.js   a script that defines the global SignalGateOSS
//                        (window.SignalGateOSS.createCollector), the file the
//                        server embeds and serves at a versioned URL
// plus the type declarations. The output carries no build time or path, so
// unchanged sources rebuild to the same bytes (and the same SRI hash).
export default defineConfig({
  entry: { index: 'src/index.ts' },
  format: ['esm', 'cjs', 'iife'],
  globalName: 'SignalGateOSS',
  platform: 'browser',
  target: 'es2020',
  dts: true,
  minify: true,
  sourcemap: false,
  splitting: false,
  // Keeps dotfiles such as dist/.gitkeep.
  clean: ['!.gitkeep'],
  outExtension({ format }) {
    return { js: format === 'esm' ? '.mjs' : format === 'iife' ? '.iife.js' : '.js' };
  },
});
