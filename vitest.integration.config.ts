import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/integration/**/*.test.ts"],
    // DBA fixtures mutate grants on the same tables and gateway login.
    fileParallelism: false,
    globalSetup: ["tests/integration/setup.ts"],
    testTimeout: 20000,
    hookTimeout: 20000,
  },
});
