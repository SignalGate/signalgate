import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

// The real-browser suite: `npm run test:browser` here, or
// `make test-collector-browser` at the repository root (which builds dist/
// first). It drives a Chromium-based browser through playwright-core and
// downloads none (see tests-browser/browser.ts for which one it starts).
// `npm test` never collects it: vitest.config.ts includes tests/ only.
export default defineConfig({
  root: fileURLToPath(new URL('..', import.meta.url)),
  test: {
    environment: 'node',
    include: ['tests-browser/**/*.test.ts'],
    testTimeout: 30_000,
    hookTimeout: 60_000,
    fileParallelism: false,
  },
});
