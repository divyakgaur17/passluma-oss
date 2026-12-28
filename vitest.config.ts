import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
  resolve: {
    alias: {
      "@passluma/crypto": fileURLToPath(
        new URL("./packages/crypto/src/index.ts", import.meta.url),
      ),
      "@passluma/vault-core": fileURLToPath(
        new URL("./packages/vault-core/src/index.ts", import.meta.url),
      ),
      "@passluma/ui": fileURLToPath(
        new URL("./packages/ui/src/index.ts", import.meta.url),
      ),
    },
  },
  test: {
    // Full-strength Argon2id tests run in parallel on 2-vCPU CI runners.
    testTimeout: 30_000,
    include: [
      "services/**/*.test.ts",
      "packages/**/*.test.ts",
      "apps/**/*.test.ts",
    ],
  },
});
