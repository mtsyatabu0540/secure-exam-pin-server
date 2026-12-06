import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64ToBytes, hashPin } from "../src/lib/crypto";
import { wibDayStartSec } from "../src/lib/time";
import {
  DAY,
  adminFetch,
  allPins,
  brokenDb,
  json,
  loginAdmin,
  nowSec,
  seedLog,
  seedPin,
} from "./helpers";

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

async function expectError(res: Response, status: number, code: string): Promise<void> {
  expect(res.status).toBe(status);
  expect((await json(res)).error.code).toBe(code);
}

const PIN = "482915";

describe("GET /admin/status", () => {
  it("tanpa sesi -> 401; POST -> 405", async () => {
    await expectError(await adminFetch("/api/v1/admin/status", null), 401, "UNAUTHORIZED");
    const s = await loginAdmin();
    const res = await adminFetch("/api/v1/admin/status", s, { method: "POST" });
    await expectError(res, 405, "METHOD_NOT_ALLOWED");
    expect(res.headers.get("Allow")).toBe("GET");
  });

  it("PIN aktif: ringkasan lengkap tanpa nilai PIN", async () => {
    const p = await seedPin({ pin: PIN, expiresAt: nowSec() + 7200 });
    const res = await adminFetch("/api/v1/admin/status", await loginAdmin());
    expect(res.status).toBe(200);
    const body = await json(res);

    expect(body.server).toEqual({ status: "ok", database: "ok", timezone: "Asia/Jakarta" });
    expect(body.pin).toMatchObject({
      state: "active",
      pin_version: p.id,
      period_key: p.periodKey,
      rotation_type: "auto",
      expires_at_epoch: p.expiresAt,
    });
    expect(Math.abs(body.pin.seconds_remaining - 7200)).toBeLessThanOrEqual(3);
    expect(JSON.stringify(body)).not.toContain(PIN);
    expect(JSON.stringify(body)).not.toContain("pin_encrypted");
  });

  it("pergantian berikutnya = 00.00 WIB berikutnya", async () => {
    const body = await json(await adminFetch("/api/v1/admin/status", await loginAdmin()));
    const expected = wibDayStartSec(new Date()) + DAY;
    expect(body.next_rotation.at_epoch).toBe(expected);
    expect(body.next_rotation.seconds_until).toBeGreaterThan(0);
    expect(body.next_rotation.seconds_until).toBeLessThanOrEqual(DAY);
    expect(body.next_rotation.at).toMatch(/T00:00:00\+07:00$/);
  });

  it("PIN aktif tetapi sudah lewat masa berlaku -> state 'expired'", async () => {
    const p = await seedPin({ issuedAt: nowSec() - DAY, expiresAt: nowSec() - 5 });
    const body = await json(await adminFetch("/api/v1/admin/status", await loginAdmin()));
    expect(body.pin).toMatchObject({ state: "expired", pin_version: p.id });
  });

  it("tanpa PIN -> 'unavailable', tanpa pergantian terakhir", async () => {
    const body = await json(await adminFetch("/api/v1/admin/status", await loginAdmin()));
    expect(body.pin).toEqual({ state: "unavailable" });
    expect(body.last_rotation).toBeNull();
    expect(body.recent_failures_24h).toBe(0);
  });

  it("pergantian terakhir = log sukses terbaru; kegagalan 24 jam dihitung terpisah", async () => {
    await seedLog({ type: "auto", status: "success", createdAt: nowSec() - 500 });
    await seedLog({ type: "emergency", status: "success", createdAt: nowSec() - 100, admin: "Pak Budi" });
    await seedLog({ type: "auto", status: "failed", createdAt: nowSec() - 50, description: "ROTATION_ERROR" });
    await seedLog({ type: "emergency", status: "skipped", createdAt: nowSec() - 40 });
    await seedLog({ type: "auto", status: "failed", createdAt: nowSec() - DAY - 100 }); // > 24 jam

    const body = await json(await adminFetch("/api/v1/admin/status", await loginAdmin()));
    expect(body.last_rotation).toMatchObject({ type: "emergency", admin_identifier: "Pak Budi" });
    expect(body.last_rotation.at).toMatch(/\+07:00$/);
    expect(body.recent_failures_24h).toBe(1);
  });

  it("database rusak: tetap 200 dengan database 'error' (dashboard bisa menampilkan masalahnya)", async () => {
    const s = await loginAdmin();
    const res = await adminFetch("/api/v1/admin/status", s, {}, { DB: brokenDb() });
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body.server.database).toBe("error");
    expect(body.pin.state).toBe("unavailable");
    expect(JSON.stringify(body)).not.toContain("boom");
  });
});

describe("GET /admin/pin", () => {
  it("tanpa sesi -> 401; POST -> 405", async () => {
    await expectError(await adminFetch("/api/v1/admin/pin", null), 401, "UNAUTHORIZED");
    const s = await loginAdmin();
    await expectError(await adminFetch("/api/v1/admin/pin", s, { method: "POST" }), 405, "METHOD_NOT_ALLOWED");
  });

  it("mengembalikan PIN aktif terbaca, tanpa cache", async () => {
    const p = await seedPin({ pin: PIN });
    const res = await adminFetch("/api/v1/admin/pin", await loginAdmin());
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    const body = await json(res);
    expect(body).toMatchObject({ success: true, pin: PIN, pin_version: p.id });
    expect(body.expires_at).toMatch(/\+07:00$/);
  });

  it("tidak ada PIN aktif -> 404 PIN_UNAVAILABLE", async () => {
    await expectError(await adminFetch("/api/v1/admin/pin", await loginAdmin()), 404, "PIN_UNAVAILABLE");
  });

  it("PIN aktif yang sudah lewat masa berlaku tidak ditampilkan", async () => {
    await seedPin({ issuedAt: nowSec() - DAY, expiresAt: nowSec() - 1 });
    await expectError(await adminFetch("/api/v1/admin/pin", await loginAdmin()), 404, "PIN_UNAVAILABLE");
  });

  it("kunci enkripsi berbeda -> 500 PIN_UNREADABLE tanpa membocorkan apa pun", async () => {
    await seedPin({ pin: PIN });
    const other = btoa(String.fromCharCode(...new Array<number>(32).fill(9)));
    const res = await adminFetch("/api/v1/admin/pin", await loginAdmin(), {}, { PIN_ENC_KEY: other });
    const text = await res.text();
    expect(res.status).toBe(500);
    expect(JSON.parse(text).error.code).toBe("PIN_UNREADABLE");
    expect(text).not.toContain(PIN);
  });

  it("ciphertext dipindah ke baris lain (AAD tidak cocok) -> PIN_UNREADABLE", async () => {
    await seedPin({ pin: PIN });
    await env.DB.prepare("UPDATE pin_settings SET period_key = '2000-01-01'").run();
    await expectError(await adminFetch("/api/v1/admin/pin", await loginAdmin()), 500, "PIN_UNREADABLE");
  });

  it("database rusak -> 503", async () => {
    const s = await loginAdmin();
    await expectError(await adminFetch("/api/v1/admin/pin", s, {}, { DB: brokenDb() }), 503, "SERVICE_UNAVAILABLE");
  });

  it("PIN yang ditampilkan konsisten dengan verifier yang dikirim ke aplikasi", async () => {
    const p = await seedPin({ pin: PIN });
    const shown = (await json(await adminFetch("/api/v1/admin/pin", await loginAdmin()))).pin as string;
    expect(await hashPin(shown, base64ToBytes(p.rec.salt), p.rec.iterations)).toBe(p.rec.pin_hash);
  });
});

describe("GET /admin/history", () => {
  async function seedManyLogs(n: number): Promise<void> {
    const base = nowSec() - n - 10;
    for (let start = 0; start < n; start += 50) {
      const stmts = [];
      for (let i = start; i < Math.min(start + 50, n); i++) {
        stmts.push(
          env.DB.prepare(
            "INSERT INTO pin_rotation_logs (rotation_type, created_at, status, description) VALUES ('auto', ?1, 'success', ?2)",
          ).bind(base + i, `log-${i}`),
        );
      }
      await env.DB.batch(stmts);
    }
  }

  it("tanpa sesi -> 401; POST -> 405", async () => {
    await expectError(await adminFetch("/api/v1/admin/history", null), 401, "UNAUTHORIZED");
    const s = await loginAdmin();
    await expectError(await adminFetch("/api/v1/admin/history", s, { method: "POST" }), 405, "METHOD_NOT_ALLOWED");
  });

  it("kosong -> daftar kosong", async () => {
    const body = await json(await adminFetch("/api/v1/admin/history", await loginAdmin()));
    expect(body).toEqual({ success: true, items: [] });
  });

  it("bawaan 20 item, terbaru lebih dulu", async () => {
    await seedManyLogs(25);
    const { items } = await json(await adminFetch("/api/v1/admin/history", await loginAdmin()));
    expect(items).toHaveLength(20);
    expect(items[0].description).toBe("log-24");
    expect(items[19].description).toBe("log-5");
  });

  it("limit dihormati dan dibatasi maksimum 100", async () => {
    await seedManyLogs(105);
    const s = await loginAdmin();
    expect((await json(await adminFetch("/api/v1/admin/history?limit=5", s))).items).toHaveLength(5);
    expect((await json(await adminFetch("/api/v1/admin/history?limit=1", s))).items).toHaveLength(1);
    expect((await json(await adminFetch("/api/v1/admin/history?limit=150", s))).items).toHaveLength(100);
  });

  it.each(["0", "-1", "abc", "2.5", "1000", "", "5;DROP TABLE pin_settings", "%205"])(
    "limit tidak valid %j -> 400",
    async (limit) => {
      const res = await adminFetch(`/api/v1/admin/history?limit=${limit}`, await loginAdmin());
      await expectError(res, 400, "INVALID_REQUEST");
    },
  );

  it("bentuk item: gabungan log + PIN terkait, tanpa kolom PIN", async () => {
    const p = await seedPin({ pin: PIN });
    await seedLog({ type: "emergency", status: "success", admin: "Pak Budi", description: "Pergantian darurat", pinSettingId: p.id });
    await seedLog({ type: "auto", status: "failed", description: "ROTATION_ERROR" });

    const { items } = await json(await adminFetch("/api/v1/admin/history", await loginAdmin()));
    expect(items).toHaveLength(2);
    for (const it of items) {
      expect(Object.keys(it).sort()).toEqual(
        [
          "admin_identifier",
          "at",
          "description",
          "expires_at",
          "id",
          "issued_at",
          "period_key",
          "pin_status",
          "pin_version",
          "status",
          "type",
        ].sort(),
      );
    }
    const failed = items[0];
    expect(failed).toMatchObject({ status: "failed", pin_version: null, period_key: null, issued_at: null, expires_at: null, pin_status: null });
    const ok = items[1];
    expect(ok).toMatchObject({
      type: "emergency",
      status: "success",
      admin_identifier: "Pak Budi",
      pin_version: p.id,
      period_key: p.periodKey,
      pin_status: "active",
    });
    expect(ok.issued_at).toMatch(/\+07:00$/);
    expect(JSON.stringify(items)).not.toContain(PIN);
  });

  it("log tetap tampil walau PIN terkait sudah dihapus (ON DELETE SET NULL)", async () => {
    const p = await seedPin();
    await seedLog({ pinSettingId: p.id });
    await env.DB.prepare("DELETE FROM pin_settings WHERE id = ?1").bind(p.id).run();
    const { items } = await json(await adminFetch("/api/v1/admin/history", await loginAdmin()));
    expect(items).toHaveLength(1);
    expect(items[0].pin_version).toBeNull();
    expect(await allPins()).toHaveLength(0);
  });

  it("database rusak -> 503", async () => {
    const s = await loginAdmin();
    await expectError(await adminFetch("/api/v1/admin/history", s, {}, { DB: brokenDb() }), 503, "SERVICE_UNAVAILABLE");
  });
});
