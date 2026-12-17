import { defineConfig } from "vitest/config";

// The default suite collects test/**/*.test.ts only: the runners that drive a
// real server (test/t1/*.t1.ts) are never part of it.
export default defineConfig({
  test: {
    include: ["test/**/*.test.ts"],
    environment: "node",
    testTimeout: 30_000,
    hookTimeout: 30_000,
  },
});
