import { fileURLToPath } from "node:url";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// Tes berjalan di runtime Workers (workerd) dengan D1 lokal yang di-reset tiap tes.
// Sengaja TIDAK memuat wrangler.toml / .dev.vars: semua binding dan rahasia tes
// ditentukan eksplisit (test/helpers.ts) agar hasil sama di mesin mana pun dan di CI.
export default defineConfig({
  plugins: [
    cloudflareTest(async () => {
      const migrations = await readD1Migrations(fileURLToPath(new URL("./migrations", import.meta.url)));
      return {
        main: "./src/index.ts",
        miniflare: {
          compatibilityDate: "2025-09-01",
          compatibilityFlags: ["nodejs_compat"],
          d1Databases: ["DB"],
          bindings: { TEST_MIGRATIONS: migrations },
        },
      };
    }),
  ],
  test: {
    include: ["test/**/*.test.ts"],
    setupFiles: ["./test/setup.ts"],
    // Semua berkas tes memakai satu D1; jalankan berurutan agar tidak saling menimpa.
    fileParallelism: false,
  },
});
