import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { decryptPin } from "../src/lib/crypto";
import { emergencyRotate } from "../src/services/emergency-rotation";
import { ensureDailyPin } from "../src/services/pin-rotation";
import { DAY, TEST_SECRETS, allPins, makeEnv } from "./helpers";

// Skenario beberapa hari berturut-turut, termasuk cron yang terlewat dan PIN darurat.
const at = (iso: string): Date => new Date(iso);
const sec = (iso: string): number => Date.parse(iso) / 1000;

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

async function expectOneActive(periodKey: string, sequence: number) {
  const act = (await allPins()).filter((p) => p.status === "active");
  expect(act).toHaveLength(1);
  expect(act[0]).toMatchObject({ period_key: periodKey, sequence });
  return act[0];
}

describe("siklus PIN beberapa hari", () => {
  it("otomatis -> darurat -> hari berikutnya otomatis baru -> cron terlewat -> pulih", async () => {
    const env = makeEnv();

    // Hari 1 (6 Des): cron utama 00.00 WIB
    expect(await ensureDailyPin(env, at("2026-12-05T17:00:00Z"))).toBe("created");
    await expectOneActive("2026-12-06", 0);

    // Cron cadangan 15 menit kemudian: tidak ada perubahan
    expect(await ensureDailyPin(env, at("2026-12-05T17:15:00Z"))).toBe("exists");

    // 10.00 WIB: darurat
    const e1 = await emergencyRotate(env, at("2026-12-06T03:00:00Z"), "admin", "soal bocor");
    expect(e1.ok).toBe(true);
    await expectOneActive("2026-12-06", 1);

    // Cron cadangan siang hari tidak menimpa PIN darurat
    expect(await ensureDailyPin(env, at("2026-12-06T06:00:00Z"))).toBe("exists");
    await expectOneActive("2026-12-06", 1);

    // Hari 2 (7 Des): 00.00 WIB, PIN darurat kedaluwarsa tepat di tengah malam
    expect(await ensureDailyPin(env, at("2026-12-06T17:00:00Z"))).toBe("created");
    const day2 = await expectOneActive("2026-12-07", 0);
    expect(day2.issued_at).toBe(sec("2026-12-06T17:00:00Z"));
    const emergency = (await allPins()).find((p) => p.sequence === 1)!;
    expect(emergency.status).toBe("expired"); // kedaluwarsa, bukan diganti
    expect(emergency.expires_at).toBe(sec("2026-12-06T17:00:00Z"));

    // Hari 3 dan 4 terlewat (cron mati); 10 Des 00.20 WIB cron cadangan memulihkan
    expect(await ensureDailyPin(env, at("2026-12-09T17:20:00Z"))).toBe("created");
    const day5 = await expectOneActive("2026-12-10", 0);
    expect(day5.issued_at).toBe(sec("2026-12-09T17:00:00Z"));
    expect(day5.expires_at).toBe(day5.issued_at + DAY);
    expect((await allPins()).find((p) => p.period_key === "2026-12-07")!.status).toBe("expired");
  });

  it("semua PIN dalam satu rangkaian dapat didekripsi dengan AAD masing-masing dan saling berbeda hash", async () => {
    const env = makeEnv();
    await ensureDailyPin(env, at("2026-12-05T17:00:00Z"));
    await emergencyRotate(env, at("2026-12-06T03:00:00Z"), "admin", null);
    await ensureDailyPin(env, at("2026-12-06T17:00:00Z"));
    const pins = await allPins();
    expect(pins).toHaveLength(3);
    for (const p of pins) {
      const pin = await decryptPin(p.pin_encrypted, TEST_SECRETS.PIN_ENC_KEY, `${p.period_key}:${p.sequence}`);
      expect(pin).toMatch(/^\d{6}$/);
    }
    expect(new Set(pins.map((p) => p.pin_hash)).size).toBe(3);
  });

  it("masa berlaku PIN darurat dan otomatis sama-sama berakhir 00.00 WIB (kelipatan 24 jam dari 17.00 UTC)", async () => {
    const env = makeEnv();
    await ensureDailyPin(env, at("2026-12-05T17:00:00Z"));
    await emergencyRotate(env, at("2026-12-06T09:41:00Z"), "admin", null);
    for (const p of await allPins()) {
      expect((p.expires_at - 17 * 3600) % DAY).toBe(0);
    }
  });
});
