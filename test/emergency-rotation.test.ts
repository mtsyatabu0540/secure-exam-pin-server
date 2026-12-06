import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64ToBytes, decryptPin, hashPin } from "../src/lib/crypto";
import {
  MAX_REASON_LENGTH,
  emergencyLockoutRemainingSec,
  emergencyRotate,
  logEmergencyOutcome,
  recordEmergencyAttempt,
} from "../src/services/emergency-rotation";
import { LOCK_MAX_FAILURES, LOCK_WINDOW_SEC, recordLoginAttempt } from "../src/services/admin-auth";
import { DAY, TEST_SECRETS, allLogs, allPins, brokenDb, makeEnv, racingDb, seedPin } from "./helpers";

const sec = (iso: string): number => Date.parse(iso) / 1000;
const NOW = new Date("2026-12-06T03:00:00Z"); // 10.00 WIB
const NOW_SEC = NOW.getTime() / 1000;
const DAY_START = sec("2026-12-05T17:00:00Z");
const NEXT_MIDNIGHT = DAY_START + DAY;
const PERIOD = "2026-12-06";

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const seedAuto = () => seedPin({ periodKey: PERIOD, issuedAt: DAY_START, expiresAt: NEXT_MIDNIGHT, pin: "482915" });
const active = async () => (await allPins()).filter((p) => p.status === "active");

describe("emergencyRotate", () => {
  it("mengganti PIN aktif: lama superseded, baru emergency sequence 1 berlaku sampai 00.00 WIB berikutnya", async () => {
    const old = await seedAuto();
    const r = await emergencyRotate(makeEnv(), NOW, "admin", "soal bocor");
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r).toMatchObject({ sequence: 1, issuedAt: NOW_SEC, expiresAt: NEXT_MIDNIGHT });

    const pins = await allPins();
    expect(pins).toHaveLength(2);
    expect(pins.find((p) => p.id === old.id)).toMatchObject({ status: "superseded", superseded_at: NOW_SEC });
    const fresh = pins.find((p) => p.id === r.pinVersion);
    expect(fresh).toMatchObject({
      period_key: PERIOD,
      sequence: 1,
      rotation_type: "emergency",
      status: "active",
      issued_at: NOW_SEC,
      expires_at: NEXT_MIDNIGHT,
      iterations: 100_000,
    });
    expect(await active()).toHaveLength(1);
  });

  it("PIN baru terenkripsi dengan AAD period_key:sequence dan hash-nya cocok", async () => {
    await seedAuto();
    const r = await emergencyRotate(makeEnv(), NOW, "admin", null);
    if (!r.ok) throw new Error("harus ok");
    const p = (await allPins()).find((x) => x.id === r.pinVersion);
    const pin = await decryptPin(p.pin_encrypted, TEST_SECRETS.PIN_ENC_KEY, `${PERIOD}:1`);
    expect(pin).toMatch(/^\d{6}$/);
    expect(await hashPin(pin, base64ToBytes(p.salt), p.iterations)).toBe(p.pin_hash);
    await expect(decryptPin(p.pin_encrypted, TEST_SECRETS.PIN_ENC_KEY, `${PERIOD}:0`)).rejects.toThrow();
  });

  it("log audit: admin, alasan, pin_setting_id; tanpa PIN", async () => {
    await seedAuto();
    const r = await emergencyRotate(makeEnv(), NOW, "Pak Budi", "soal bocor");
    if (!r.ok) throw new Error("harus ok");
    const logs = await allLogs();
    expect(logs).toHaveLength(1);
    expect(logs[0]).toMatchObject({
      rotation_type: "emergency",
      status: "success",
      admin_identifier: "Pak Budi",
      description: "Pergantian darurat: soal bocor",
      pin_setting_id: r.pinVersion,
    });
  });

  it("tanpa alasan: deskripsi polos", async () => {
    await seedAuto();
    await emergencyRotate(makeEnv(), NOW, "admin", null);
    expect((await allLogs())[0].description).toBe("Pergantian darurat");
  });

  it("pergantian berulang menaikkan sequence; selalu satu PIN aktif", async () => {
    await seedAuto();
    const r1 = await emergencyRotate(makeEnv(), NOW, "admin", null);
    const r2 = await emergencyRotate(makeEnv(), new Date(NOW.getTime() + 60_000), "admin", null);
    const r3 = await emergencyRotate(makeEnv(), new Date(NOW.getTime() + 120_000), "admin", null);
    expect([r1, r2, r3].map((r) => (r.ok ? r.sequence : -1))).toEqual([1, 2, 3]);
    const pins = await allPins();
    expect(pins.map((p) => p.status)).toEqual(["superseded", "superseded", "superseded", "active"]);
    expect(await active()).toHaveLength(1);
  });

  it("tanpa PIN otomatis hari ini: tetap berhasil dengan sequence 1", async () => {
    const r = await emergencyRotate(makeEnv(), NOW, "admin", null);
    expect(r).toMatchObject({ ok: true, sequence: 1 });
    expect(await active()).toHaveLength(1);
  });

  it("PIN kemarin yang masih berstatus active (cron belum jalan) ikut di-supersede", async () => {
    const yesterday = await seedPin({ periodKey: "2026-12-05", issuedAt: DAY_START - DAY, expiresAt: DAY_START });
    const r = await emergencyRotate(makeEnv(), NOW, "admin", null);
    expect(r.ok).toBe(true);
    expect((await allPins()).find((p) => p.id === yesterday.id).status).toBe("superseded");
    expect(await active()).toHaveLength(1);
  });

  it("balapan: bila ada pergantian lain menyela -> CONFLICT dan tidak ada yang berubah", async () => {
    await seedAuto();
    const db = racingDb(env.DB, async () => {
      await seedPin({
        periodKey: PERIOD,
        type: "emergency",
        sequence: 1,
        issuedAt: NOW_SEC + 1,
        expiresAt: NEXT_MIDNIGHT,
        pin: "907246",
      });
    });
    const r = await emergencyRotate(makeEnv({ DB: db }), NOW, "admin", null);
    expect(r).toEqual({ ok: false, reason: "CONFLICT" });

    const pins = await allPins();
    expect(pins).toHaveLength(2); // seq 0 (superseded oleh penyela) + seq 1 (penyela)
    expect(pins.filter((p) => p.sequence === 2)).toHaveLength(0);
    expect((await active())[0]).toMatchObject({ sequence: 1, rotation_type: "emergency" });
    expect(await allLogs()).toHaveLength(0); // tidak ada log sukses palsu
  });

  it("kunci enkripsi rusak: melempar sebelum menulis; PIN lama tetap aktif", async () => {
    const old = await seedAuto();
    await expect(emergencyRotate(makeEnv({ PIN_ENC_KEY: "pendek" }), NOW, "admin", null)).rejects.toThrow(
      "PIN_ENC_KEY_INVALID",
    );
    const pins = await allPins();
    expect(pins).toHaveLength(1);
    expect(pins[0]).toMatchObject({ id: old.id, status: "active" });
  });

  it("MAX_REASON_LENGTH = 200", () => {
    expect(MAX_REASON_LENGTH).toBe(200);
  });
});

describe("lockout pergantian darurat (scope 'emergency')", () => {
  const fail = (key: string, at: number) => recordEmergencyAttempt(makeEnv(), key, false, at);
  const remaining = (key: string, at = NOW_SEC) => emergencyLockoutRemainingSec(makeEnv(), key, at);

  it("7 kegagalan: belum terkunci; 8: terkunci", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES - 1; i++) await fail("k", NOW_SEC - 10);
    expect(await remaining("k")).toBe(0);
    await fail("k", NOW_SEC - 10);
    expect(await remaining("k")).toBeGreaterThan(0);
  });

  it("sisa waktu = 15 menit dihitung dari kegagalan ke-8 terbaru", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) await fail("k", NOW_SEC - 100);
    expect(await remaining("k")).toBe(LOCK_WINDOW_SEC - 100);
  });

  it("kegagalan di luar jendela 15 menit tidak dihitung", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) await fail("k", NOW_SEC - LOCK_WINDOW_SEC - 1);
    expect(await remaining("k")).toBe(0);
  });

  it("percobaan berhasil tidak dihitung sebagai kegagalan", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) await recordEmergencyAttempt(makeEnv(), "k", true, NOW_SEC - 10);
    expect(await remaining("k")).toBe(0);
  });

  it("per key: IP lain tidak ikut terkunci", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) await fail("k1", NOW_SEC - 10);
    expect(await remaining("k1")).toBeGreaterThan(0);
    expect(await remaining("k2")).toBe(0);
  });

  it("terpisah dari scope admin_login", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) await recordLoginAttempt(makeEnv(), "k", false, NOW_SEC - 10);
    expect(await remaining("k")).toBe(0);
  });
});

describe("logEmergencyOutcome", () => {
  it("mencatat percobaan yang ditolak/gagal", async () => {
    await logEmergencyOutcome(makeEnv(), NOW_SEC, "admin", "skipped", "Ditolak: token administrator salah");
    await logEmergencyOutcome(makeEnv(), NOW_SEC, "admin", "failed", "Pergantian darurat gagal (ROTATION_ERROR)");
    const logs = await allLogs();
    expect(logs.map((l) => [l.rotation_type, l.status])).toEqual([
      ["emergency", "skipped"],
      ["emergency", "failed"],
    ]);
  });

  it("database rusak tidak melempar", async () => {
    await expect(
      logEmergencyOutcome(makeEnv({ DB: brokenDb() }), NOW_SEC, "admin", "failed", "x"),
    ).resolves.toBeUndefined();
  });
});
