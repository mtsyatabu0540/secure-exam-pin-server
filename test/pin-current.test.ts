import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64ToBytes, hashPin } from "../src/lib/crypto";
import {
  DEFAULT_IP,
  DEVICE_ID,
  TEST_SECRETS,
  allAttempts,
  allLogs,
  allPins,
  brokenDb,
  count,
  fakeLimiter,
  json,
  nowSec,
  pinRequest,
  seedPin,
  throwingLimiter,
} from "./helpers";

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const PIN = "482915";

describe("GET /api/v1/pin/current: keberhasilan", () => {
  it("mengirim verifier PBKDF2, bukan PIN polos", async () => {
    const p = await seedPin({ pin: PIN });
    const res = await pinRequest();
    expect(res.status).toBe(200);
    const body = await json(res);

    expect(body.success).toBe(true);
    expect(body.pin_version).toBe(p.id);
    expect(body.verifier).toEqual({
      algorithm: "PBKDF2-HMAC-SHA256",
      salt: p.rec.salt,
      iterations: 100_000,
      hash: p.rec.pin_hash,
      key_length_bytes: 32,
      encoding: "base64",
    });
    expect(body).not.toHaveProperty("pin");
    expect(JSON.stringify(body)).not.toContain(PIN);
  });

  it("verifier yang diterima aplikasi dapat dipakai memeriksa PIN di HP (offline)", async () => {
    await seedPin({ pin: PIN });
    const { verifier } = await json(await pinRequest());
    const salt = base64ToBytes(verifier.salt);
    expect(await hashPin(PIN, salt, verifier.iterations)).toBe(verifier.hash);
    expect(await hashPin("000000", salt, verifier.iterations)).not.toBe(verifier.hash);
    expect(await hashPin("482916", salt, verifier.iterations)).not.toBe(verifier.hash);
  });

  it("masa berlaku, waktu server (WIB), dan sisa detik konsisten", async () => {
    const p = await seedPin({ issuedAt: nowSec() - 3600, expiresAt: nowSec() + 7200 });
    const body = await json(await pinRequest());
    expect(body.issued_at_epoch).toBe(p.issuedAt);
    expect(body.expires_at_epoch).toBe(p.expiresAt);
    expect(body.issued_at).toMatch(/\+07:00$/);
    expect(body.expires_at).toMatch(/\+07:00$/);
    expect(body.timezone).toBe("Asia/Jakarta");
    expect(Math.abs(body.server_time_epoch - nowSec())).toBeLessThanOrEqual(3);
    expect(Math.abs(body.valid_for_seconds - (p.expiresAt - nowSec()))).toBeLessThanOrEqual(3);
    expect(body.server_time).toMatch(/\+07:00$/);
  });

  it("yang disajikan adalah PIN darurat aktif, bukan PIN otomatis yang sudah di-supersede", async () => {
    await seedPin({ pin: PIN });
    const emergency = await seedPin({ type: "emergency", sequence: 1, pin: "907246" });
    const body = await json(await pinRequest());
    expect(body.pin_version).toBe(emergency.id);
    expect(body.verifier.hash).toBe(emergency.rec.pin_hash);
  });

  it("header respons aman dan tanpa CORS", async () => {
    await seedPin();
    const res = await pinRequest(
      { headers: { Origin: "https://admin.example" } },
      { ALLOWED_ORIGIN: "https://admin.example" },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("Cache-Control")).toBe("no-store");
    expect(res.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(res.headers.get("Content-Type")).toContain("application/json");
    expect(res.headers.get("Access-Control-Allow-Origin")).toBeNull();
    expect(res.headers.get("Access-Control-Allow-Credentials")).toBeNull();
  });

  it("hanya membaca: tidak menulis apa pun ke database", async () => {
    await seedPin();
    await pinRequest();
    await pinRequest();
    expect(await count("pin_settings")).toBe(1);
    expect(await count("pin_rotation_logs")).toBe(0);
    expect(await count("auth_attempts")).toBe(0);
    expect(await count("admin_nonces")).toBe(0);
  });
});

describe("GET /api/v1/pin/current: PIN tidak tersedia", () => {
  it("tanpa PIN sama sekali -> 503 PIN_UNAVAILABLE + Retry-After, dan TIDAK membuat PIN", async () => {
    const res = await pinRequest();
    expect(res.status).toBe(503);
    expect((await json(res)).error.code).toBe("PIN_UNAVAILABLE");
    expect(res.headers.get("Retry-After")).toBe("60");
    expect(await count("pin_settings")).toBe(0);
  });

  it("PIN yang lewat expires_at tidak pernah disajikan walau statusnya masih 'active' (cron gagal)", async () => {
    await seedPin({ issuedAt: nowSec() - 86_400, expiresAt: nowSec() - 1 });
    const res = await pinRequest();
    expect(res.status).toBe(503);
    expect((await json(res)).error.code).toBe("PIN_UNAVAILABLE");
  });

  it("PIN yang baru berlaku di masa depan tidak disajikan", async () => {
    await seedPin({ issuedAt: nowSec() + 600, expiresAt: nowSec() + 7200 });
    expect((await pinRequest()).status).toBe(503);
  });

  it("PIN superseded atau expired tidak disajikan", async () => {
    await seedPin({ periodKey: "2026-12-01", status: "superseded" });
    await seedPin({ periodKey: "2026-12-02", status: "expired" });
    expect((await pinRequest()).status).toBe(503);
  });

  it("database rusak -> 503 SERVICE_UNAVAILABLE tanpa membocorkan pesan error", async () => {
    const res = await pinRequest({}, { DB: brokenDb() });
    expect(res.status).toBe(503);
    const text = await res.text();
    expect(JSON.parse(text).error.code).toBe("SERVICE_UNAVAILABLE");
    expect(text).not.toContain("boom");
    expect(res.headers.get("Retry-After")).toBe("60");
  });
});

describe("GET /api/v1/pin/current: autentikasi", () => {
  it.each([
    ["tanpa X-App-Key", undefined],
    ["X-App-Key kosong", ""],
    ["X-App-Key salah", "kunci-yang-salah"],
    ["X-App-Key hampir benar", TEST_SECRETS.APP_API_KEY + "x"],
    ["X-App-Key huruf besar/kecil beda", TEST_SECRETS.APP_API_KEY.toUpperCase()],
  ])("%s -> 401 UNAUTHORIZED", async (_label, key) => {
    await seedPin();
    const res = await pinRequest({ headers: { "X-App-Key": key } });
    expect(res.status).toBe(401);
    expect(await json(res)).toEqual({
      success: false,
      error: { code: "UNAUTHORIZED", message: "Autentikasi gagal." },
    });
  });

  it("kunci lama diterima hanya selama APP_API_KEY_PREVIOUS diatur (transisi rotasi)", async () => {
    await seedPin();
    const headers = { "X-App-Key": "kunci-lama-0123456789" };
    expect((await pinRequest({ headers })).status).toBe(401);
    expect((await pinRequest({ headers }, { APP_API_KEY_PREVIOUS: "kunci-lama-0123456789" })).status).toBe(200);
  });

  it("kunci saat ini tetap diterima selama masa transisi", async () => {
    await seedPin();
    const res = await pinRequest({}, { APP_API_KEY_PREVIOUS: "kunci-lama-0123456789" });
    expect(res.status).toBe(200);
  });

  it("APP_API_KEY belum diatur -> 500 (gagal tertutup), bukan terbuka", async () => {
    await seedPin();
    const res = await pinRequest({ headers: { "X-App-Key": "" } }, { APP_API_KEY: "" });
    expect(res.status).toBe(500);
    expect((await json(res)).error.code).toBe("INTERNAL_ERROR");
  });

  it.each([
    ["tanpa header", undefined],
    ["terlalu pendek", "pendek"],
    ["karakter terlarang", "id dengan spasi dan simbol!!"],
    ["terlalu panjang", "a".repeat(65)],
  ])("X-Device-Id %s -> 400 INVALID_DEVICE_ID", async (_label, id) => {
    await seedPin();
    const res = await pinRequest({ headers: { "X-Device-Id": id } });
    expect(res.status).toBe(400);
    expect((await json(res)).error.code).toBe("INVALID_DEVICE_ID");
  });

  it("urutan: kunci salah dinilai sebelum device ID", async () => {
    const res = await pinRequest({ headers: { "X-App-Key": "salah", "X-Device-Id": "x" } });
    expect(res.status).toBe(401);
  });

  it.each(["POST", "PUT", "DELETE", "PATCH"])("metode %s -> 405 dengan Allow: GET", async (method) => {
    const res = await pinRequest({ method });
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toBe("GET");
    expect((await json(res)).error.code).toBe("METHOD_NOT_ALLOWED");
  });
});

describe("GET /api/v1/pin/current: rate limit", () => {
  it("batas IP terlampaui -> 429 sebelum menyentuh database", async () => {
    const res = await pinRequest({}, { IP_LIMITER: fakeLimiter(0), DB: brokenDb() });
    expect(res.status).toBe(429);
    expect((await json(res)).error.code).toBe("RATE_LIMITED");
    expect(res.headers.get("Retry-After")).toBe("60");
  });

  it("batas perangkat terlampaui -> 429; limiter dikunci per IP dan per device ID", async () => {
    await seedPin();
    const ip = fakeLimiter();
    const device = fakeLimiter(0);
    const res = await pinRequest({}, { IP_LIMITER: ip, DEVICE_LIMITER: device });
    expect(res.status).toBe(429);
    expect(ip.keys).toEqual([DEFAULT_IP]);
    expect(device.keys).toEqual([DEVICE_ID]);
  });

  it("kegagalan API key dibatasi lebih ketat: terlampaui -> 429, belum -> 401", async () => {
    const headers = { "X-App-Key": "salah" };
    expect((await pinRequest({ headers }, { AUTH_FAIL_LIMITER: fakeLimiter(0) })).status).toBe(429);
    expect((await pinRequest({ headers }, { AUTH_FAIL_LIMITER: fakeLimiter() })).status).toBe(401);
  });

  it("limiter gagal-auth dan perangkat tidak dipanggil bila tidak relevan", async () => {
    await seedPin();
    const authFail = fakeLimiter();
    await pinRequest({}, { AUTH_FAIL_LIMITER: authFail });
    expect(authFail.keys).toHaveLength(0);

    const device = fakeLimiter();
    await pinRequest({ headers: { "X-App-Key": "salah" } }, { DEVICE_LIMITER: device });
    expect(device.keys).toHaveLength(0);
  });

  it("gagal-terbuka: limiter rusak tidak mengunci PIN keluar", async () => {
    await seedPin();
    const res = await pinRequest(
      {},
      { IP_LIMITER: throwingLimiter, DEVICE_LIMITER: throwingLimiter, AUTH_FAIL_LIMITER: throwingLimiter },
    );
    expect(res.status).toBe(200);
  });

  it("tidak ada jejak penulisan di database walau banyak permintaan gagal", async () => {
    for (let i = 0; i < 5; i++) await pinRequest({ headers: { "X-App-Key": "salah" } });
    expect(await allAttempts()).toHaveLength(0);
    expect(await allLogs()).toHaveLength(0);
    expect(await allPins()).toHaveLength(0);
  });
});
