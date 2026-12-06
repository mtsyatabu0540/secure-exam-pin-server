import { applyD1Migrations } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { beforeEach } from "vitest";
import { resetDb } from "./helpers";

// Skema dari migrations/*.sql (idempoten: migrasi yang sudah terpasang dilewati).
await applyD1Migrations(env.DB, env.TEST_MIGRATIONS as Parameters<typeof applyD1Migrations>[1]);

// Setiap tes mulai dari database kosong.
beforeEach(async () => {
  await resetDb();
});
