import { defineConfig } from "vitest/config";

// The T1 runner only (test/t1/*.t1.ts): every scenario against a real
// signalgate serve that the repository's T1 harness started (make
// test-clients-t1). `npm test` uses vitest.config.ts and never collects it.
export default defineConfig({
  test: {
    include: ["test/t1/**/*.t1.ts"],
    environment: "node",
    testTimeout: 60_000,
    hookTimeout: 60_000,
    // One file, run as one sequence of scenarios on one server.
    fileParallelism: false,
  },
});
