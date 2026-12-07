import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64ToBytes, hashPin } from "../src/lib/crypto";
import { issueNonce } from "../src/services/admin-auth";
import { ensureDailyPin } from "../src/services/pin-rotation";
import {
  DAY,
  TEST_SECRETS,
  adminFetch,
  allAttempts,
  allLogs,
  allPins,
  emergencyRotate as rotateReq,
  failingBatchDb,
  getNonce,
  json,
  loginAdmin,
  makeEnv,
  nowSec,
  pinRequest,
  racingDb,
  seedPin,
  tamperCookie,
} from "./helpers";
import { wibDateKey } from "../src/lib/time";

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

const PATH = "/api/v1/admin/emergency-rotate";
const OLD_PIN = "482915";
const activePins = async () => (await allPins()).filter((p) => p.status === "active");

describe("POST /admin/emergency-rotate: berhasil", () => {
  it("mengganti PIN, respons tanpa PIN, berlaku sampai 00.00 WIB berikutnya", async () => {
    const old = await seedPin({ pin: OLD_PIN });
    const s = await loginAdmin();
    const res = await rotateReq(s, { reason: "soal bocor" });
    expect(res.status).toBe(200);
    const body = await json(res);

    expect(body).toMatchObject({ success: true, rotation_type: "emergency", sequence: 1, rotated_by: "admin" });
    expect(body).not.toHaveProperty("pin");
    expect(JSON.stringify(body)).not.toContain(OLD_PIN);
    expect((body.expires_at_epoch - 17 * 3600) % DAY).toBe(0); // tepat 00.00 WIB
    expect(body.expires_at_epoch).toBeGreaterThan(nowSec());
    expect(body.expires_at_epoch - nowSec()).toBeLessThanOrEqual(DAY);
    expect(body.issued_at).toMatch(/\+07:00$/);

    const pins = await allPins();
    expect(pins.find((p) => p.id === old.id)!.status).toBe("superseded");
    expect(pins.find((p) => p.id === body.pin_version)).toMatchObject({
      status: "active",
      rotation_type: "emergency",
      sequence: 1,
    });
    expect(await activePins()).toHaveLength(1);
  });

  it("aplikasi siswa langsung menerima verifier PIN baru; verifier lama tidak lagi disajikan", async () => {
    const old = await seedPin({ pin: OLD_PIN });
    const before = await json(await pinRequest());
    expect(before.verifier.hash).toBe(old.rec.pin_hash);

    const s = await loginAdmin();
    const rot = await json(await rotateReq(s));
    const after = await json(await pinRequest());

    expect(after.pin_version).toBe(rot.pin_version);
    expect(after.verifier.hash).not.toBe(old.rec.pin_hash);
    expect(after.expires_at_epoch).toBe(rot.expires_at_epoch);

    // PIN yang dilihat admin cocok dengan verifier yang diterima aplikasi, dan PIN lama tidak lagi cocok.
    const shown = (await json(await adminFetch("/api/v1/admin/pin", s))).pin as string;
    const salt = base64ToBytes(after.verifier.salt);
    expect(await hashPin(shown, salt, after.verifier.iterations)).toBe(after.verifier.hash);
    expect(await hashPin(OLD_PIN, salt, after.verifier.iterations)).not.toBe(after.verifier.hash);
  });

  it("muncul di riwayat dengan admin dan alasan", async () => {
    await seedPin();
    const s = await loginAdmin({ identifier: "Pak Budi" });
    await rotateReq(s, { reason: "soal bocor" });
    const { items } = await json(await adminFetch("/api/v1/admin/history", s));
    expect(items[0]).toMatchObject({
      type: "emergency",
      status: "success",
      admin_identifier: "Pak Budi",
      description: "Pergantian darurat: soal bocor",
    });
  });

  it("tanpa PIN otomatis hari ini: tetap berhasil (sequence 1)", async () => {
    const res = await rotateReq(await loginAdmin());
    expect(res.status).toBe(200);
    expect((await json(res)).sequence).toBe(1);
  });

  it("pergantian kedua -> sequence 2, tetap satu PIN aktif", async () => {
    await seedPin();
    const s = await loginAdmin();
    expect((await json(await rotateReq(s))).sequence).toBe(1);
    expect((await json(await rotateReq(s))).sequence).toBe(2);
    expect(await activePins()).toHaveLength(1);
  });

  it("cron/ensureDailyPin sesudahnya tidak menimpa PIN darurat", async () => {
    await seedPin();
    const s = await loginAdmin();
    const rot = await json(await rotateReq(s));
    expect(await ensureDailyPin(makeEnv(), new Date())).toBe("exists");
    const act = await activePins();
    expect(act).toHaveLength(1);
    expect(act[0].id).toBe(rot.pin_version);
  });

  it("alasan tepat 200 karakter diterima", async () => {
    await seedPin();
    expect((await rotateReq(await loginAdmin(), { reason: "a".repeat(200) })).status).toBe(200);
  });

  it("karakter kontrol di alasan diganti spasi; alasan kosong/spasi saja dianggap tanpa alasan", async () => {
    await seedPin();
    const s = await loginAdmin();
    await rotateReq(s, { reason: "a\nb\tc" });
    await rotateReq(s, { reason: "   \n  " });
    await rotateReq(s, { reason: null });
    const descriptions = (await allLogs()).map((l) => l.description);
    expect(descriptions).toEqual(["Pergantian darurat: a b c", "Pergantian darurat", "Pergantian darurat"]);
  });
});

describe("POST /admin/emergency-rotate: nonce dan token", () => {
  it("nonce hanya sekali pakai: replay -> 400 NONCE_INVALID tanpa PIN baru", async () => {
    await seedPin();
    const s = await loginAdmin();
    const nonce = await getNonce(s);
    expect((await rotateReq(s, { nonce })).status).toBe(200);
    await expectError(await rotateReq(s, { nonce }), 400, "NONCE_INVALID");
    expect(await allPins()).toHaveLength(2);
  });

  it("nonce tak dikenal atau sudah kedaluwarsa -> 400 NONCE_INVALID", async () => {
    await seedPin();
    const s = await loginAdmin();
    await expectError(await rotateReq(s, { nonce: "x".repeat(20) }), 400, "NONCE_INVALID");
    const { nonce } = await issueNonce(makeEnv(), nowSec() - 120);
    await expectError(await rotateReq(s, { nonce }), 400, "NONCE_INVALID");
    expect(await allPins()).toHaveLength(1);
  });

  it("token salah -> 403 TOKEN_INVALID (bukan 401), dicatat 'skipped', PIN tidak berubah, nonce hangus", async () => {
    const old = await seedPin();
    const s = await loginAdmin();
    const nonce = await getNonce(s);
    await expectError(await rotateReq(s, { nonce, token: "salah" }), 403, "TOKEN_INVALID");

    expect(await allPins()).toHaveLength(1);
    expect((await allPins())[0]).toMatchObject({ id: old.id, status: "active" });
    expect(await allLogs()).toMatchObject([
      {
        rotation_type: "emergency",
        status: "skipped",
        admin_identifier: "admin",
        description: "Ditolak: token administrator salah",
      },
    ]);
    expect((await allAttempts()).filter((a) => a.scope === "emergency")).toMatchObject([{ scope: "emergency", success: 0 }]);

    // nonce yang sama tidak bisa dicoba lagi dengan token lain
    await expectError(await rotateReq(s, { nonce }), 400, "NONCE_INVALID");
  });

  it("tanpa oracle tebak token: nonce buruk + token salah -> NONCE_INVALID dan token tidak diperiksa", async () => {
    await seedPin();
    const s = await loginAdmin();
    await expectError(await rotateReq(s, { nonce: "x".repeat(20), token: "salah" }), 400, "NONCE_INVALID");
    expect((await allAttempts()).filter((a) => a.scope === "emergency")).toHaveLength(0);
    expect(await allLogs()).toHaveLength(0);
  });

  it("lockout: 8 token salah -> percobaan ke-9 (token benar) dikunci 429 dan PIN tidak berubah", async () => {
    const old = await seedPin();
    const s = await loginAdmin();
    for (let i = 0; i < 8; i++) await expectError(await rotateReq(s, { token: `salah-${i}` }), 403, "TOKEN_INVALID");

    const locked = await rotateReq(s);
    await expectError(locked, 429, "TOO_MANY_ATTEMPTS");
    expect(Number(locked.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(await allPins()).toHaveLength(1);
    expect((await allPins())[0].id).toBe(old.id);
  });

  it("lockout darurat terpisah dari login: login dari IP yang sama tetap bisa", async () => {
    await seedPin();
    const s = await loginAdmin();
    for (let i = 0; i < 8; i++) await rotateReq(s, { token: "salah" });
    await expectError(await rotateReq(s), 429, "TOO_MANY_ATTEMPTS");
    await expect(loginAdmin()).resolves.toBeTruthy();
  });
});

describe("POST /admin/emergency-rotate: sesi, CSRF, origin", () => {
  const body = { token: TEST_SECRETS.ADMIN_TOKEN, nonce: "x".repeat(20) };

  it("tanpa sesi -> 401", async () => {
    await expectError(await adminFetch(PATH, null, { method: "POST", body }), 401, "UNAUTHORIZED");
  });

  it("tanpa CSRF -> 403 CSRF_INVALID; PIN tidak berubah", async () => {
    await seedPin();
    const s = await loginAdmin();
    await expectError(await adminFetch(PATH, s, { method: "POST", body, csrf: false }), 403, "CSRF_INVALID");
    expect(await allPins()).toHaveLength(1);
  });

  it("lintas origin -> 403 FORBIDDEN_ORIGIN", async () => {
    const s = await loginAdmin();
    const res = await adminFetch(PATH, s, { method: "POST", body, headers: { Origin: "https://evil.example" } });
    await expectError(res, 403, "FORBIDDEN_ORIGIN");
  });

  it("GET -> 405 Allow: POST", async () => {
    const res = await adminFetch(PATH, await loginAdmin());
    await expectError(res, 405, "METHOD_NOT_ALLOWED");
    expect(res.headers.get("Allow")).toBe("POST");
  });

  it("cookie sesi kedaluwarsa tidak bisa memicu pergantian", async () => {
    await seedPin();
    const s = await loginAdmin();
    const nonce = await getNonce(s);
    const wrongSecret = { ...s, cookie: tamperCookie(s.cookie) };
    const res = await adminFetch(PATH, wrongSecret, { method: "POST", body: { token: TEST_SECRETS.ADMIN_TOKEN, nonce } });
    await expectError(res, 401, "UNAUTHORIZED");
    expect(await allPins()).toHaveLength(1);
  });
});

describe("POST /admin/emergency-rotate: validasi badan", () => {
  it("Content-Type bukan JSON -> 400", async () => {
    const s = await loginAdmin();
    const res = await adminFetch(PATH, s, { method: "POST", rawBody: "{}", headers: { "Content-Type": "text/plain" } });
    await expectError(res, 400, "INVALID_REQUEST");
  });

  it.each([
    ["JSON rusak", "{bukan json"],
    ["tanpa token", JSON.stringify({ nonce: "x".repeat(20) })],
    ["tanpa nonce", JSON.stringify({ token: "t" })],
    ["token bukan string", JSON.stringify({ token: 1, nonce: "x".repeat(20) })],
    ["nonce bukan string", JSON.stringify({ token: "t", nonce: 1 })],
    ["nonce > 128 karakter", JSON.stringify({ token: "t", nonce: "x".repeat(129) })],
    ["alasan bukan string", JSON.stringify({ token: "t", nonce: "x".repeat(20), reason: 123 })],
    ["alasan objek", JSON.stringify({ token: "t", nonce: "x".repeat(20), reason: {} })],
    ["alasan > 200 karakter", JSON.stringify({ token: "t", nonce: "x".repeat(20), reason: "a".repeat(201) })],
  ])("%s -> 400", async (_label, rawBody) => {
    await seedPin();
    const s = await loginAdmin();
    await expectError(await adminFetch(PATH, s, { method: "POST", rawBody }), 400, "INVALID_REQUEST");
    expect(await allPins()).toHaveLength(1);
  });

  it("badan > 2048 karakter -> 413", async () => {
    const s = await loginAdmin();
    const rawBody = JSON.stringify({ token: "a".repeat(3000), nonce: "x".repeat(20) });
    await expectError(await adminFetch(PATH, s, { method: "POST", rawBody }), 413, "PAYLOAD_TOO_LARGE");
  });

  it("kesalahan validasi tidak menghanguskan nonce: permintaan benar sesudahnya tetap bisa", async () => {
    await seedPin();
    const s = await loginAdmin();
    const nonce = await getNonce(s);
    await expectError(await rotateReq(s, { nonce, reason: "a".repeat(201) }), 400, "INVALID_REQUEST");
    expect((await rotateReq(s, { nonce })).status).toBe(200);
  });
});

describe("POST /admin/emergency-rotate: kegagalan sistem", () => {
  it("pergantian lain menyela -> 409 ROTATION_CONFLICT, tanpa perubahan dan tanpa log sukses", async () => {
    await seedPin({ pin: OLD_PIN });
    const s = await loginAdmin();
    const db = racingDb(env.DB, async () => {
      await seedPin({
        periodKey: wibDateKey(new Date()),
        type: "emergency",
        sequence: 1,
        issuedAt: nowSec(),
        expiresAt: nowSec() + 7200,
        pin: "907246",
      });
    });
    const res = await rotateReq(s, { envOverrides: { DB: db } });
    await expectError(res, 409, "ROTATION_CONFLICT");
    expect((await allLogs()).filter((l) => l.status === "success")).toHaveLength(0);
    expect((await activePins())[0]).toMatchObject({ sequence: 1 });
    expect((await allPins()).filter((p) => p.sequence === 2)).toHaveLength(0);
  });

  it("kunci enkripsi rusak -> 500 generik, dicatat 'failed' CONFIG_ERROR, PIN lama tetap aktif", async () => {
    const old = await seedPin();
    const s = await loginAdmin();
    const res = await rotateReq(s, { envOverrides: { PIN_ENC_KEY: "pendek" } });
    await expectError(res, 500, "INTERNAL_ERROR");
    expect(await allLogs()).toMatchObject([
      { rotation_type: "emergency", status: "failed", description: "Pergantian darurat gagal (CONFIG_ERROR)" },
    ]);
    expect(await allPins()).toHaveLength(1);
    expect((await allPins())[0]).toMatchObject({ id: old.id, status: "active" });
  });

  it("penulisan database gagal -> 503, dicatat 'failed' ROTATION_ERROR, pesan asli tidak bocor", async () => {
    await seedPin();
    const s = await loginAdmin();
    const res = await rotateReq(s, { envOverrides: { DB: failingBatchDb(env.DB) } });
    const text = await res.text();
    expect(res.status).toBe(503);
    expect(JSON.parse(text).error.code).toBe("SERVICE_UNAVAILABLE");
    expect(text).not.toContain("boom");
    expect(res.headers.get("Retry-After")).toBe("60");
    expect((await allLogs()).map((l) => [l.status, l.description])).toEqual([
      ["failed", "Pergantian darurat gagal (ROTATION_ERROR)"],
    ]);
    expect(await allPins()).toHaveLength(1);
  });
});
