import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: [
      "src/cli/nix-ca-push.e2e.test.ts",
      "src/server/portable.test.ts",
      "src/server/nix-ca-substitution.e2e.test.ts",
      "src/entry/cloudflare-config.test.ts",
    ],
  },
});
