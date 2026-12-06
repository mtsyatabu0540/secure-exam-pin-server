import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { seedPin } from "./helpers";

// Menguji aturan di migrations/0001_init.sql langsung (lapis pertahanan terakhir).
const T0 = 1_800_000_000;

function insertPin(o: Partial<Record<string, string | number | null>> = {}) {
  const v = {
    period_key: "2026-12-06",
    sequence: 0,
    iterations: 100_000,
    issued_at: T0,
    expires_at: T0 + 86_400,
    rotation_type: "auto",
    status: "expired",
    superseded_at: null,
    ...o,
  };
  return env.DB.prepare(
    `INSERT INTO pin_settings
       (period_key, sequence, pin_encrypted, pin_hash, salt, iterations, issued_at, expires_at, rotation_type, status, superseded_at)
     VALUES (?1, ?2, 'enc', 'hash', 'salt', ?3, ?4, ?5, ?6, ?7, ?8)`,
  )
    .bind(v.period_key, v.sequence, v.iterations, v.issued_at, v.expires_at, v.rotation_type, v.status, v.superseded_at)
    .run();
}

describe("pin_settings", () => {
  it("baris valid dapat disisipkan", async () => {
    await expect(insertPin()).resolves.toBeTruthy();
  });

  it("UNIQUE (period_key, sequence): cron ganda tidak membuat PIN ganda", async () => {
    await insertPin();
    await expect(insertPin()).rejects.toThrow();
  });

  it("paling banyak satu PIN berstatus active", async () => {
    await seedPin({ periodKey: "2026-12-05" });
    await expect(insertPin({ status: "active" })).rejects.toThrow();
  });

  it("banyak PIN expired/superseded boleh ada bersamaan", async () => {
    await insertPin({ period_key: "2026-12-01" });
    await insertPin({ period_key: "2026-12-02" });
    await insertPin({ period_key: "2026-12-03", status: "superseded", superseded_at: T0 });
  });

  it.each([
    ["period_key bukan 10 karakter", { period_key: "2026-12-6" }],
    ["sequence negatif", { sequence: -1 }],
    ["auto dengan sequence 1", { rotation_type: "auto", sequence: 1 }],
    ["emergency dengan sequence 0", { rotation_type: "emergency", sequence: 0 }],
    ["iterasi < 100.000", { iterations: 99_999 }],
    ["expires_at <= issued_at", { expires_at: T0 }],
    ["superseded tanpa superseded_at", { status: "superseded", superseded_at: null }],
    ["status tidak dikenal", { status: "hapus" }],
    ["rotation_type tidak dikenal", { rotation_type: "manual" }],
  ])("menolak: %s", async (_label, override) => {
    await expect(insertPin(override)).rejects.toThrow();
  });
});

describe("tabel lain", () => {
  it("pin_rotation_logs menolak status/jenis tidak dikenal dan deskripsi > 500 karakter", async () => {
    const ins = (type: string, status: string, desc: string | null) =>
      env.DB.prepare(
        "INSERT INTO pin_rotation_logs (rotation_type, created_at, status, description) VALUES (?1, ?2, ?3, ?4)",
      )
        .bind(type, T0, status, desc)
        .run();
    await expect(ins("auto", "success", "ok")).resolves.toBeTruthy();
    await expect(ins("auto", "selesai", "x")).rejects.toThrow();
    await expect(ins("manual", "success", "x")).rejects.toThrow();
    await expect(ins("auto", "success", "x".repeat(501))).rejects.toThrow();
  });

  it("admin_nonces: expires_at harus setelah created_at", async () => {
    const ins = (created: number, expires: number) =>
      env.DB.prepare("INSERT INTO admin_nonces (nonce_hash, created_at, expires_at) VALUES (?1, ?2, ?3)")
        .bind(`h${created}${expires}`, created, expires)
        .run();
    await expect(ins(T0, T0 + 60)).resolves.toBeTruthy();
    await expect(ins(T0, T0)).rejects.toThrow();
  });

  it("auth_attempts: scope harus admin_login atau emergency", async () => {
    const ins = (scope: string) =>
      env.DB.prepare("INSERT INTO auth_attempts (scope, key_hash, attempted_at, success) VALUES (?1, 'k', ?2, 0)")
        .bind(scope, T0)
        .run();
    await expect(ins("admin_login")).resolves.toBeTruthy();
    await expect(ins("emergency")).resolves.toBeTruthy();
    await expect(ins("lainnya")).rejects.toThrow();
  });
});
