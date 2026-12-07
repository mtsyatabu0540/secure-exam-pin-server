import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64ToBytes, decryptPin, hashPin, isWeakPin } from "../src/lib/crypto";
import { ensureDailyPin, housekeeping, runScheduled } from "../src/services/pin-rotation";
import { DAY, TEST_SECRETS, allLogs, allPins, brokenDb, count, makeEnv, seedLog, seedPin } from "./helpers";

const sec = (iso: string): number => Date.parse(iso) / 1000;

// 10.00 WIB, 6 Desember 2026. period_key "2026-12-06"; hari WIB dimulai 17.00 UTC sehari sebelumnya.
const NOW = new Date("2026-12-06T03:00:00Z");
const NOW_SEC = NOW.getTime() / 1000;
const DAY_START = sec("2026-12-05T17:00:00Z");
const PERIOD = "2026-12-06";

let errorSpy: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  errorSpy = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const active = async () => (await allPins()).filter((p) => p.status === "active");

describe("ensureDailyPin: pembuatan PIN", () => {
  it("membuat PIN otomatis untuk tanggal WIB hari ini", async () => {
    expect(await ensureDailyPin(makeEnv(), NOW)).toBe("created");
    const pins = await allPins();
    expect(pins).toHaveLength(1);
    const p = pins[0];
    expect(p).toMatchObject({
      period_key: PERIOD,
      sequence: 0,
      rotation_type: "auto",
      status: "active",
      iterations: 100_000,
      issued_at: DAY_START, // 00.00 WIB
      expires_at: DAY_START + DAY, // 00.00 WIB berikutnya
    });
  });

  it("PIN tersimpan terenkripsi, bisa didekripsi, 6 digit, tidak lemah, dan hash-nya cocok", async () => {
    await ensureDailyPin(makeEnv(), NOW);
    const p = (await allPins())[0];
    const pin = await decryptPin(p.pin_encrypted, TEST_SECRETS.PIN_ENC_KEY, `${PERIOD}:0`);
    expect(pin).toMatch(/^\d{6}$/);
    expect(isWeakPin(pin)).toBe(false);
    expect(await hashPin(pin, base64ToBytes(p.salt), p.iterations)).toBe(p.pin_hash);
    for (const col of ["pin_encrypted", "pin_hash", "salt"]) expect(String(p[col])).not.toContain(pin);
  });

  it("menulis log audit 'success' tanpa PIN", async () => {
    await ensureDailyPin(makeEnv(), NOW);
    const logs = await allLogs();
    const p = (await allPins())[0];
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatchObject({
      rotation_type: "auto",
      status: "success",
      description: "Pergantian otomatis harian",
      pin_setting_id: p.id,
      admin_identifier: null,
    });
  });

  it("tepat 00.00 WIB (17.00 UTC) memakai tanggal baru", async () => {
    await ensureDailyPin(makeEnv(), new Date("2026-12-05T17:00:00Z"));
    expect((await allPins())[0]).toMatchObject({ period_key: PERIOD, issued_at: DAY_START });
  });

  it("satu detik sebelum 00.00 WIB masih tanggal lama", async () => {
    await ensureDailyPin(makeEnv(), new Date("2026-12-05T16:59:59Z"));
    expect((await allPins())[0]).toMatchObject({ period_key: "2026-12-05", expires_at: DAY_START });
  });

  it("cron cadangan terlambat (17.15 UTC) memulihkan PIN dengan masa berlaku penuh sejak 00.00 WIB", async () => {
    expect(await ensureDailyPin(makeEnv(), new Date("2026-12-05T17:15:00Z"))).toBe("created");
    expect((await allPins())[0]).toMatchObject({ issued_at: DAY_START, expires_at: DAY_START + DAY });
  });
});

describe("ensureDailyPin: idempotensi dan balapan", () => {
  it("panggilan kedua tidak membuat apa pun (PIN, log)", async () => {
    await ensureDailyPin(makeEnv(), NOW);
    const before = (await allPins())[0];
    expect(await ensureDailyPin(makeEnv(), NOW)).toBe("exists");
    expect(await allPins()).toHaveLength(1);
    expect(await allLogs()).toHaveLength(1);
    expect((await allPins())[0].pin_hash).toBe(before.pin_hash);
  });

  it("banyak cron serentak menghasilkan tepat satu PIN dan satu log", async () => {
    const outcomes = await Promise.all(Array.from({ length: 6 }, () => ensureDailyPin(makeEnv(), NOW)));
    expect(outcomes.filter((o) => o === "created")).toHaveLength(1);
    expect(await allPins()).toHaveLength(1);
    expect(await active()).toHaveLength(1);
    expect(await allLogs()).toHaveLength(1);
  });

  it("cron terlambat tidak menimpa PIN darurat pada tanggal yang sama", async () => {
    const emergency = await seedPin({
      periodKey: PERIOD,
      type: "emergency",
      sequence: 1,
      issuedAt: NOW_SEC - 600,
      expiresAt: DAY_START + DAY,
    });
    expect(await ensureDailyPin(makeEnv(), NOW)).toBe("exists");
    const pins = await allPins();
    expect(pins).toHaveLength(1);
    expect(pins[0]).toMatchObject({ id: emergency.id, status: "active", rotation_type: "emergency" });
    expect(await allLogs()).toHaveLength(0);
  });
});

describe("ensureDailyPin: pergantian hari", () => {
  it("PIN kemarin -> expired (bukan superseded), PIN baru menjadi satu-satunya yang aktif", async () => {
    const yesterday = await seedPin({
      periodKey: "2026-12-05",
      issuedAt: DAY_START - DAY,
      expiresAt: DAY_START,
    });
    await ensureDailyPin(makeEnv(), NOW);
    const pins = await allPins();
    expect(pins.find((p) => p.id === yesterday.id)).toMatchObject({ status: "expired", superseded_at: null });
    const act = await active();
    expect(act).toHaveLength(1);
    expect(act[0].period_key).toBe(PERIOD);
  });

  it("anomali: PIN aktif lain yang belum lewat masa berlaku di-supersede agar indeks 'satu aktif' tidak tabrakan", async () => {
    const stray = await seedPin({ periodKey: "2026-12-04", issuedAt: DAY_START - 2 * DAY, expiresAt: NOW_SEC + 9999 });
    expect(await ensureDailyPin(makeEnv(), NOW)).toBe("created");
    const pins = await allPins();
    const old = pins.find((p) => p.id === stray.id);
    expect(old.status).toBe("superseded");
    expect(old.superseded_at).toBe(NOW_SEC);
    expect(await active()).toHaveLength(1);
  });
});

describe("ensureDailyPin: kegagalan", () => {
  it("kunci enkripsi tidak valid -> CONFIG_ERROR, tidak ada PIN, log 'failed' generik", async () => {
    await expect(ensureDailyPin(makeEnv({ PIN_ENC_KEY: "pendek" }), NOW)).rejects.toThrow("CONFIG_ERROR");
    expect(await allPins()).toHaveLength(0);
    const logs = await allLogs();
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatchObject({ rotation_type: "auto", status: "failed", description: "CONFIG_ERROR" });
  });

  it("log gagal dibatasi satu per jam", async () => {
    const bad = makeEnv({ PIN_ENC_KEY: "pendek" });
    await expect(ensureDailyPin(bad, NOW)).rejects.toThrow();
    await expect(ensureDailyPin(bad, new Date(NOW.getTime() + 15 * 60_000))).rejects.toThrow();
    expect(await allLogs()).toHaveLength(1);
    await expect(ensureDailyPin(bad, new Date(NOW.getTime() + 3_601_000))).rejects.toThrow();
    expect(await allLogs()).toHaveLength(2);
  });

  it("database rusak -> ROTATION_ERROR tanpa membocorkan pesan asli", async () => {
    const err = await ensureDailyPin(makeEnv({ DB: brokenDb() }), NOW).catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toBe("ROTATION_ERROR");
  });

  it("pemulihan: setelah kunci diperbaiki, run berikutnya membuat PIN", async () => {
    await expect(ensureDailyPin(makeEnv({ PIN_ENC_KEY: "pendek" }), NOW)).rejects.toThrow();
    expect(await ensureDailyPin(makeEnv(), new Date(NOW.getTime() + 15 * 60_000))).toBe("created");
    expect(await active()).toHaveLength(1);
  });

  it("pesan error di console tidak memuat detail internal", async () => {
    await expect(ensureDailyPin(makeEnv({ PIN_ENC_KEY: "pendek" }), NOW)).rejects.toThrow();
    const printed = JSON.stringify(errorSpy.mock.calls);
    expect(printed).toContain("CONFIG_ERROR");
    expect(printed).not.toContain("pendek");
  });
});

describe("housekeeping", () => {
  it("menandai PIN aktif yang sudah lewat masa berlaku sebagai expired", async () => {
    const stale = await seedPin({ periodKey: "2026-12-04", issuedAt: NOW_SEC - 2 * DAY, expiresAt: NOW_SEC - 1 });
    await housekeeping(makeEnv(), NOW);
    expect((await allPins()).find((p) => p.id === stale.id).status).toBe("expired");
  });

  it("batas tepat: expires_at == sekarang dianggap kedaluwarsa", async () => {
    const edge = await seedPin({ periodKey: "2026-12-05", issuedAt: NOW_SEC - DAY, expiresAt: NOW_SEC });
    await housekeeping(makeEnv(), NOW);
    expect((await allPins()).find((p) => p.id === edge.id).status).toBe("expired");
  });

  it("PIN yang masih berlaku tidak disentuh", async () => {
    const ok = await seedPin({ periodKey: PERIOD, issuedAt: NOW_SEC - 60, expiresAt: NOW_SEC + 60 });
    await housekeeping(makeEnv(), NOW);
    expect((await allPins()).find((p) => p.id === ok.id).status).toBe("active");
  });

  it("menghapus nonce kedaluwarsa dan percobaan > 7 hari; data baru dipertahankan", async () => {
    const ins = (nonce: string, created: number, expires: number) =>
      env.DB.prepare("INSERT INTO admin_nonces (nonce_hash, created_at, expires_at) VALUES (?1, ?2, ?3)")
        .bind(nonce, created, expires)
        .run();
    await ins("lama", NOW_SEC - 500, NOW_SEC - 100);
    await ins("baru", NOW_SEC - 10, NOW_SEC + 50);
    const att = (key: string, at: number) =>
      env.DB.prepare("INSERT INTO auth_attempts (scope, key_hash, attempted_at, success) VALUES ('admin_login', ?1, ?2, 0)")
        .bind(key, at)
        .run();
    await att("usang", NOW_SEC - 8 * DAY);
    await att("segar", NOW_SEC - 6 * DAY);

    await housekeeping(makeEnv(), NOW);

    const nonces = (await env.DB.prepare("SELECT nonce_hash FROM admin_nonces").all()).results.map((r) => r.nonce_hash);
    expect(nonces).toEqual(["baru"]);
    const keys = (await env.DB.prepare("SELECT key_hash FROM auth_attempts").all()).results.map((r) => r.key_hash);
    expect(keys).toEqual(["segar"]);
  });

  it("tidak menyentuh log audit", async () => {
    await seedLog({ createdAt: NOW_SEC - 30 * DAY });
    await housekeeping(makeEnv(), NOW);
    expect(await count("pin_rotation_logs")).toBe(1);
  });
});

describe("runScheduled", () => {
  it("membuat PIN dan menjalankan housekeeping", async () => {
    await env.DB.prepare("INSERT INTO admin_nonces (nonce_hash, created_at, expires_at) VALUES ('lama', ?1, ?2)")
      .bind(NOW_SEC - 500, NOW_SEC - 100)
      .run();
    await runScheduled(makeEnv(), NOW);
    expect(await active()).toHaveLength(1);
    expect(await count("admin_nonces")).toBe(0);
  });

  it("rotasi gagal: housekeeping tetap berjalan dan error dilempar ulang (run ditandai gagal)", async () => {
    await env.DB.prepare("INSERT INTO admin_nonces (nonce_hash, created_at, expires_at) VALUES ('lama', ?1, ?2)")
      .bind(NOW_SEC - 500, NOW_SEC - 100)
      .run();
    await expect(runScheduled(makeEnv({ PIN_ENC_KEY: "pendek" }), NOW)).rejects.toThrow("CONFIG_ERROR");
    expect(await count("admin_nonces")).toBe(0);
  });

  it("housekeeping gagal tidak membatalkan rotasi", async () => {
    // DB asli untuk rotasi; housekeeping memakai batch() yang gagal.
    const real = env.DB;
    let batchCalls = 0;
    const flaky = {
      prepare: (q: string) => real.prepare(q),
      batch: async (s: D1PreparedStatement[]) => {
        batchCalls++;
        if (batchCalls > 1) throw new Error("boom-rahasia-internal"); // batch #1 = rotasi, #2 = housekeeping
        return real.batch(s);
      },
    } as unknown as D1Database;
    await expect(runScheduled(makeEnv({ DB: flaky }), NOW)).resolves.toBeUndefined();
    expect(await active()).toHaveLength(1);
  });
});
