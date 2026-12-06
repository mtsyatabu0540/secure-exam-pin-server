import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { base64UrlToBytes, bytesToBase64Url, sha256Hex } from "../src/lib/security";
import {
  LOCK_MAX_FAILURES,
  LOCK_WINDOW_SEC,
  NONCE_TTL_SEC,
  SESSION_TTL_SEC,
  consumeNonce,
  cookieName,
  getAdminConfig,
  ipKeyHash,
  issueNonce,
  recordLoginAttempt,
  verifyAdminToken,
} from "../src/services/admin-auth";
import {
  DEFAULT_IP,
  ORIGIN,
  TEST_SECRETS,
  adminCfg,
  adminFetch,
  allAttempts,
  brokenDb,
  count,
  fakeLimiter,
  forgeSession,
  getNonce,
  json,
  loginAdmin,
  makeEnv,
  nowSec,
  send,
} from "./helpers";
import type { Env } from "../src/types";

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

const GOOD = { token: TEST_SECRETS.ADMIN_TOKEN };

function login(
  body: unknown,
  o: { ip?: string; headers?: Record<string, string | undefined>; raw?: string; method?: string } = {},
  envOverrides: Partial<Env> = {},
): Promise<Response> {
  return send(
    "/api/v1/admin/login",
    {
      method: o.method ?? "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": o.ip ?? DEFAULT_IP, ...o.headers },
      body: o.method === "GET" ? undefined : (o.raw ?? JSON.stringify(body)),
    },
    envOverrides,
  );
}

const keyHashFor = (ip: string) => ipKeyHash(adminCfg(), ip);

describe("POST /admin/login", () => {
  it("token benar -> 200, cookie sesi HttpOnly/Secure/SameSite=Strict, token CSRF", async () => {
    const res = await login(GOOD);
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body).toMatchObject({ success: true, identifier: "admin" });
    expect(typeof body.csrf_token).toBe("string");
    expect(body.csrf_token.length).toBeGreaterThanOrEqual(20);
    expect(Math.abs(body.expires_at_epoch - (nowSec() + SESSION_TTL_SEC))).toBeLessThanOrEqual(3);
    expect(body.expires_at).toMatch(/\+07:00$/);

    const cookie = res.headers.get("Set-Cookie")!;
    expect(cookie).toMatch(/^__Host-admin_session=[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+;/);
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("Secure");
    expect(cookie).toContain("SameSite=Strict");
    expect(cookie).toContain("Path=/");
    expect(cookie).toContain(`Max-Age=${SESSION_TTL_SEC}`);
    expect(cookie).not.toContain("Domain"); // syarat awalan __Host-
    expect(cookie).not.toContain(TEST_SECRETS.ADMIN_TOKEN);
  });

  it("identifier kustom dipakai untuk audit", async () => {
    const body = await json(await login({ ...GOOD, identifier: "Pak Budi" }));
    expect(body.identifier).toBe("Pak Budi");
  });

  it.each([["a;b"], ["x".repeat(33)], [123], [""], ["<script>"], [null]])(
    "identifier tidak valid %j -> 400",
    async (identifier) => {
      await expectError(await login({ ...GOOD, identifier }), 400, "INVALID_REQUEST");
    },
  );

  it("token salah -> 401 tanpa cookie; percobaan tercatat dengan hash IP (bukan IP asli)", async () => {
    const res = await login({ token: "salah" });
    await expectError(res, 401, "UNAUTHORIZED");
    expect(res.headers.get("Set-Cookie")).toBeNull();
    const rows = await allAttempts();
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ scope: "admin_login", success: 0 });
    expect(rows[0].key_hash).toBe(await keyHashFor(DEFAULT_IP));
    expect(rows[0].key_hash).toHaveLength(32);
    expect(rows[0].key_hash).not.toContain(DEFAULT_IP);
  });

  it("token benar tercatat sebagai percobaan berhasil", async () => {
    await login(GOOD);
    expect((await allAttempts())[0]).toMatchObject({ scope: "admin_login", success: 1 });
  });

  it("token hampir benar (beda satu karakter / huruf besar) ditolak", async () => {
    await expectError(await login({ token: TEST_SECRETS.ADMIN_TOKEN + "x" }), 401, "UNAUTHORIZED");
    await expectError(await login({ token: TEST_SECRETS.ADMIN_TOKEN.toUpperCase() }), 401, "UNAUTHORIZED");
  });

  it("mode development: cookie tanpa Secure dan tanpa awalan __Host-", async () => {
    const res = await login(GOOD, {}, { ENVIRONMENT: "development" });
    const cookie = res.headers.get("Set-Cookie")!;
    expect(cookie).toMatch(/^admin_session=/);
    expect(cookie).not.toContain("Secure");
    expect(cookie).toContain("HttpOnly");
    expect(cookie).toContain("SameSite=Strict");
  });

  describe("validasi permintaan (tidak mencatat percobaan)", () => {
    it("Content-Type bukan JSON -> 400", async () => {
      await expectError(await login(GOOD, { headers: { "Content-Type": "text/plain" } }), 400, "INVALID_REQUEST");
    });

    it.each([
      ["JSON rusak", "{bukan json"],
      ["tanpa token", "{}"],
      ["token angka", '{"token":123}'],
      ["token kosong", '{"token":""}'],
      ["token > 256 karakter", JSON.stringify({ token: "a".repeat(257) })],
      ["array", "[]"],
      ["null", "null"],
    ])("%s -> 400", async (_label, raw) => {
      await expectError(await login(null, { raw }), 400, "INVALID_REQUEST");
      expect(await count("auth_attempts")).toBe(0);
    });

    it("badan > 2048 karakter -> 413", async () => {
      const raw = JSON.stringify({ token: "a".repeat(3000) });
      await expectError(await login(null, { raw }), 413, "PAYLOAD_TOO_LARGE");
    });

    it("metode GET -> 405 Allow: POST", async () => {
      const res = await login(null, { method: "GET" });
      await expectError(res, 405, "METHOD_NOT_ALLOWED");
      expect(res.headers.get("Allow")).toBe("POST");
    });
  });

  describe("origin (anti-CSRF login lintas situs)", () => {
    it("Origin asing -> 403 FORBIDDEN_ORIGIN tanpa cookie", async () => {
      const res = await login(GOOD, { headers: { Origin: "https://evil.example" } });
      await expectError(res, 403, "FORBIDDEN_ORIGIN");
      expect(res.headers.get("Set-Cookie")).toBeNull();
    });

    it("Origin sama dengan host Worker -> diterima (ALLOWED_ORIGIN kosong)", async () => {
      expect((await login(GOOD, { headers: { Origin: ORIGIN } })).status).toBe(200);
    });

    it("ALLOWED_ORIGIN diatur: hanya origin itu yang diterima", async () => {
      const e = { ALLOWED_ORIGIN: "https://admin.example" };
      expect((await login(GOOD, { headers: { Origin: "https://admin.example" } }, e)).status).toBe(200);
      await expectError(await login(GOOD, { headers: { Origin: ORIGIN } }, e), 403, "FORBIDDEN_ORIGIN");
      await expectError(await login(GOOD, { headers: { Origin: "https://admin.example.evil.com" } }, e), 403, "FORBIDDEN_ORIGIN");
    });
  });

  describe("konfigurasi (gagal tertutup)", () => {
    it.each([
      ["ADMIN_TOKEN kosong", { ADMIN_TOKEN: "" }],
      ["ADMIN_TOKEN < 32 karakter", { ADMIN_TOKEN: "x".repeat(31) }],
      ["SESSION_SECRET kosong", { SESSION_SECRET: "" }],
      ["SESSION_SECRET < 32 karakter", { SESSION_SECRET: "x".repeat(31) }],
    ])("%s -> 500, tidak ada yang bisa login", async (_label, override) => {
      const res = await login({ token: override.ADMIN_TOKEN ?? TEST_SECRETS.ADMIN_TOKEN }, {}, override);
      await expectError(res, 500, "INTERNAL_ERROR");
      expect(res.headers.get("Set-Cookie")).toBeNull();
    });

    it("getAdminConfig: null bila pendek; secure kecuali ENVIRONMENT=development", () => {
      expect(getAdminConfig(makeEnv({ ADMIN_TOKEN: "pendek" }))).toBeNull();
      expect(getAdminConfig(makeEnv())?.secure).toBe(true);
      expect(getAdminConfig(makeEnv({ ENVIRONMENT: "production" }))?.secure).toBe(true);
      expect(getAdminConfig(makeEnv({ ENVIRONMENT: "development" }))?.secure).toBe(false);
    });
  });

  it("database rusak -> 503 tanpa membocorkan pesan error", async () => {
    const res = await login(GOOD, {}, { DB: brokenDb() });
    expect(res.status).toBe(503);
    const text = await res.text();
    expect(JSON.parse(text).error.code).toBe("SERVICE_UNAVAILABLE");
    expect(text).not.toContain("boom");
    expect(res.headers.get("Set-Cookie")).toBeNull();
  });
});

describe("lockout brute force login", () => {
  it("8 kegagalan -> percobaan ke-9 dikunci (429) walau token benar", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) {
      await expectError(await login({ token: `salah-${i}` }), 401, "UNAUTHORIZED");
    }
    const locked = await login({ token: "salah-lagi" });
    await expectError(locked, 429, "TOO_MANY_ATTEMPTS");
    const retry = Number(locked.headers.get("Retry-After"));
    expect(retry).toBeGreaterThan(0);
    expect(retry).toBeLessThanOrEqual(LOCK_WINDOW_SEC);

    const withGoodToken = await login(GOOD);
    await expectError(withGoodToken, 429, "TOO_MANY_ATTEMPTS");
    expect(withGoodToken.headers.get("Set-Cookie")).toBeNull();
  });

  it("permintaan yang dikunci tidak dicatat (kunci tidak memperpanjang dirinya sendiri)", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) await login({ token: "salah" });
    await login({ token: "salah" });
    await login(GOOD);
    expect(await count("auth_attempts")).toBe(LOCK_MAX_FAILURES);
  });

  it("7 kegagalan lalu token benar -> berhasil", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES - 1; i++) await login({ token: "salah" });
    expect((await login(GOOD)).status).toBe(200);
  });

  it("per IP: IP lain tidak ikut terkunci", async () => {
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) await login({ token: "salah" }, { ip: "198.51.100.1" });
    await expectError(await login(GOOD, { ip: "198.51.100.1" }), 429, "TOO_MANY_ATTEMPTS");
    expect((await login(GOOD, { ip: "198.51.100.2" })).status).toBe(200);
  });

  it("kegagalan di luar jendela 15 menit tidak dihitung", async () => {
    const hash = await keyHashFor(DEFAULT_IP);
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) {
      await recordLoginAttempt(makeEnv(), hash, false, nowSec() - LOCK_WINDOW_SEC - 5);
    }
    await expectError(await login({ token: "salah" }), 401, "UNAUTHORIZED");
    expect((await login(GOOD)).status).toBe(200);
  });

  it("kunci berakhir sendiri: sisa waktu kecil -> Retry-After kecil", async () => {
    const hash = await keyHashFor(DEFAULT_IP);
    for (let i = 0; i < LOCK_MAX_FAILURES; i++) {
      await recordLoginAttempt(makeEnv(), hash, false, nowSec() - (LOCK_WINDOW_SEC - 20));
    }
    const res = await login(GOOD);
    await expectError(res, 429, "TOO_MANY_ATTEMPTS");
    expect(Number(res.headers.get("Retry-After"))).toBeLessThanOrEqual(25);
  });
});

describe("GET /admin/session", () => {
  it("sesi valid -> authenticated, csrf sama dengan saat login", async () => {
    const s = await loginAdmin({ identifier: "Bu Sari" });
    const res = await adminFetch("/api/v1/admin/session", s);
    expect(res.status).toBe(200);
    expect(await json(res)).toMatchObject({
      success: true,
      authenticated: true,
      identifier: "Bu Sari",
      csrf_token: s.csrf,
    });
  });

  it("tanpa cookie -> 401", async () => {
    await expectError(await adminFetch("/api/v1/admin/session", null), 401, "UNAUTHORIZED");
  });

  it("tanda tangan diubah -> 401", async () => {
    const s = await loginAdmin();
    const last = s.cookie.slice(-1);
    const tampered = { ...s, cookie: s.cookie.slice(0, -1) + (last === "A" ? "B" : "A") };
    await expectError(await adminFetch("/api/v1/admin/session", tampered), 401, "UNAUTHORIZED");
  });

  it("payload diubah (exp/sub) dengan tanda tangan lama -> 401", async () => {
    const f = await forgeSession();
    const [payload, sig] = f.cookieValue.split(".") as [string, string];
    const obj = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payload)));
    obj.exp += 100_000;
    obj.sub = "penyerang";
    const forged = bytesToBase64Url(new TextEncoder().encode(JSON.stringify(obj)));
    const cookie = `${cookieName(adminCfg())}=${forged}.${sig}`;
    await expectError(await adminFetch("/api/v1/admin/session", { cookie, csrf: f.csrf }), 401, "UNAUTHORIZED");
  });

  it("ditandatangani dengan rahasia lain -> 401", async () => {
    const f = await forgeSession({ secret: "rahasia-penyerang-0123456789-abcdefghij" });
    await expectError(await adminFetch("/api/v1/admin/session", f), 401, "UNAUTHORIZED");
  });

  it("kedaluwarsa (> 1 jam) -> 401; masih sisa 2 menit -> 200", async () => {
    const expired = await forgeSession({ issuedAtSec: nowSec() - SESSION_TTL_SEC - 10 });
    await expectError(await adminFetch("/api/v1/admin/session", expired), 401, "UNAUTHORIZED");
    const almost = await forgeSession({ issuedAtSec: nowSec() - SESSION_TTL_SEC + 120 });
    expect((await adminFetch("/api/v1/admin/session", almost)).status).toBe(200);
  });

  it("mengganti SESSION_SECRET mencabut semua sesi", async () => {
    const s = await loginAdmin();
    const res = await adminFetch("/api/v1/admin/session", s, {}, { SESSION_SECRET: "rahasia-baru-0123456789-abcdefghijklmnop" });
    await expectError(res, 401, "UNAUTHORIZED");
  });

  it.each([
    ["tanpa nilai", ""],
    ["tanpa titik", "abc"],
    ["tiga bagian", "a.b.c"],
    ["hanya titik", "."],
    ["bukan base64url", "%%%.%%%"],
  ])("cookie rusak (%s) -> 401", async (_label, value) => {
    const cookie = `${cookieName(adminCfg())}=${value}`;
    await expectError(await adminFetch("/api/v1/admin/session", { cookie, csrf: "x" }), 401, "UNAUTHORIZED");
  });

  it("identifier tidak valid di dalam payload bertanda tangan benar tetap ditolak", async () => {
    const f = await forgeSession({ identifier: "bad;id" });
    await expectError(await adminFetch("/api/v1/admin/session", f), 401, "UNAUTHORIZED");
  });

  it("cookie dengan nama tanpa awalan __Host- diabaikan di mode produksi", async () => {
    const f = await forgeSession();
    const plain = { cookie: `admin_session=${f.cookieValue}`, csrf: f.csrf };
    await expectError(await adminFetch("/api/v1/admin/session", plain), 401, "UNAUTHORIZED");
  });

  it("mode development memakai nama cookie tanpa awalan", async () => {
    const dev = { ENVIRONMENT: "development" } as const;
    const s = await loginAdmin({ envOverrides: dev });
    expect(s.cookie).toMatch(/^admin_session=/);
    expect((await adminFetch("/api/v1/admin/session", s, {}, dev)).status).toBe(200);
    await expectError(await adminFetch("/api/v1/admin/session", s), 401, "UNAUTHORIZED");
  });

  it("POST -> 405", async () => {
    const s = await loginAdmin();
    const res = await adminFetch("/api/v1/admin/session", s, { method: "POST" });
    await expectError(res, 405, "METHOD_NOT_ALLOWED");
    expect(res.headers.get("Allow")).toBe("GET");
  });
});

describe("POST /admin/logout", () => {
  it("menghapus cookie (Max-Age=0, nilai kosong)", async () => {
    const res = await adminFetch("/api/v1/admin/logout", await loginAdmin(), { method: "POST" });
    expect(res.status).toBe(200);
    const cookie = res.headers.get("Set-Cookie")!;
    expect(cookie).toMatch(/^__Host-admin_session=;/);
    expect(cookie).toContain("Max-Age=0");
    expect(cookie).toContain("HttpOnly");
  });

  it("lintas origin -> 403; GET -> 405", async () => {
    const s = await loginAdmin();
    await expectError(
      await adminFetch("/api/v1/admin/logout", s, { method: "POST", headers: { Origin: "https://evil.example" } }),
      403,
      "FORBIDDEN_ORIGIN",
    );
    await expectError(await adminFetch("/api/v1/admin/logout", s), 405, "METHOD_NOT_ALLOWED");
  });
});

describe("POST /admin/nonce dan CSRF", () => {
  it("tanpa sesi -> 401", async () => {
    await expectError(await adminFetch("/api/v1/admin/nonce", null, { method: "POST" }), 401, "UNAUTHORIZED");
  });

  it("sesi tanpa header CSRF -> 403 CSRF_INVALID", async () => {
    const s = await loginAdmin();
    await expectError(await adminFetch("/api/v1/admin/nonce", s, { method: "POST", csrf: false }), 403, "CSRF_INVALID");
  });

  it("CSRF salah atau milik sesi lain -> 403", async () => {
    const a = await loginAdmin();
    const b = await loginAdmin();
    expect(a.csrf).not.toBe(b.csrf);
    await expectError(await adminFetch("/api/v1/admin/nonce", a, { method: "POST", csrf: "salah" }), 403, "CSRF_INVALID");
    await expectError(await adminFetch("/api/v1/admin/nonce", a, { method: "POST", csrf: b.csrf }), 403, "CSRF_INVALID");
  });

  it("lintas origin -> 403 FORBIDDEN_ORIGIN", async () => {
    const s = await loginAdmin();
    const res = await adminFetch("/api/v1/admin/nonce", s, { method: "POST", headers: { Origin: "https://evil.example" } });
    await expectError(res, 403, "FORBIDDEN_ORIGIN");
  });

  it("GET -> 405", async () => {
    await expectError(await adminFetch("/api/v1/admin/nonce", await loginAdmin()), 405, "METHOD_NOT_ALLOWED");
  });

  it("nonce valid 60 detik; hanya hash-nya yang disimpan", async () => {
    const s = await loginAdmin();
    const res = await adminFetch("/api/v1/admin/nonce", s, { method: "POST" });
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body.nonce).toMatch(/^[A-Za-z0-9_-]{16,64}$/);
    expect(body.valid_for_seconds).toBe(NONCE_TTL_SEC);
    expect(body.expires_at_epoch - nowSec()).toBeLessThanOrEqual(NONCE_TTL_SEC);

    const rows = (await env.DB.prepare("SELECT * FROM admin_nonces").all()).results;
    expect(rows).toHaveLength(1);
    expect(rows[0]!.nonce_hash).toBe(await sha256Hex(body.nonce));
    expect(rows[0]!.nonce_hash).not.toBe(body.nonce);
    expect(rows[0]!.used_at).toBeNull();
  });

  it("setiap permintaan menghasilkan nonce berbeda", async () => {
    const s = await loginAdmin();
    expect(await getNonce(s)).not.toBe(await getNonce(s));
  });

  it("database rusak -> 503", async () => {
    const s = await loginAdmin();
    const res = await adminFetch("/api/v1/admin/nonce", s, { method: "POST" }, { DB: brokenDb() });
    await expectError(res, 503, "SERVICE_UNAVAILABLE");
  });
});

describe("nonce sekali pakai (service)", () => {
  const e = () => makeEnv();

  it("valid dipakai sekali; pemakaian kedua gagal", async () => {
    const { nonce } = await issueNonce(e(), nowSec());
    expect(await consumeNonce(e(), nonce, nowSec())).toBe(true);
    expect(await consumeNonce(e(), nonce, nowSec())).toBe(false);
  });

  it("kedaluwarsa ditolak, termasuk tepat pada batasnya", async () => {
    const now = nowSec();
    const old = await issueNonce(e(), now - NONCE_TTL_SEC - 10);
    expect(await consumeNonce(e(), old.nonce, now)).toBe(false);
    const edge = await issueNonce(e(), now - NONCE_TTL_SEC); // expires_at == now
    expect(await consumeNonce(e(), edge.nonce, now)).toBe(false);
  });

  it.each([undefined, null, 123, {}, "", "pendek", "ada spasi di sini 0123456789", "x".repeat(65), "!!!!!!!!!!!!!!!!!!"])(
    "format tidak valid %j ditolak",
    async (bad) => {
      expect(await consumeNonce(e(), bad, nowSec())).toBe(false);
    },
  );

  it("nonce tak dikenal ditolak", async () => {
    expect(await consumeNonce(e(), "x".repeat(24), nowSec())).toBe(false);
  });

  it("dipakai serentak: tepat satu yang berhasil", async () => {
    const { nonce } = await issueNonce(e(), nowSec());
    const results = await Promise.all(Array.from({ length: 6 }, () => consumeNonce(e(), nonce, nowSec())));
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it("nonce berbeda saling independen", async () => {
    const a = await issueNonce(e(), nowSec());
    const b = await issueNonce(e(), nowSec());
    expect(await consumeNonce(e(), a.nonce, nowSec())).toBe(true);
    expect(await consumeNonce(e(), b.nonce, nowSec())).toBe(true);
  });

  it("issueNonce: berlaku NONCE_TTL_SEC dari sekarang", async () => {
    const now = nowSec();
    expect((await issueNonce(e(), now)).expiresAt).toBe(now + NONCE_TTL_SEC);
  });
});

describe("verifyAdminToken", () => {
  it("benar / salah / beda huruf besar", async () => {
    const cfg = adminCfg();
    expect(await verifyAdminToken(cfg, TEST_SECRETS.ADMIN_TOKEN)).toBe(true);
    expect(await verifyAdminToken(cfg, "salah")).toBe(false);
    expect(await verifyAdminToken(cfg, TEST_SECRETS.ADMIN_TOKEN.toUpperCase())).toBe(false);
    expect(await verifyAdminToken(cfg, "")).toBe(false);
  });
});

describe("CORS dan batas laju admin", () => {
  const ALLOWED = "https://admin.example";

  it("preflight dari origin yang diizinkan -> 204 dengan header CORS persis", async () => {
    const res = await send(
      "/api/v1/admin/login",
      { method: "OPTIONS", headers: { Origin: ALLOWED } },
      { ALLOWED_ORIGIN: ALLOWED },
    );
    expect(res.status).toBe(204);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ALLOWED);
    expect(res.headers.get("Access-Control-Allow-Credentials")).toBe("true");
    expect(res.headers.get("Access-Control-Allow-Methods")).toBe("GET, POST, OPTIONS");
    expect(res.headers.get("Access-Control-Allow-Headers")).toBe("Content-Type, X-CSRF-Token");
    expect(res.headers.get("Vary")).toBe("Origin");
  });

  it("preflight dari origin lain, mirip, atau tanpa ALLOWED_ORIGIN -> 403", async () => {
    const pre = (origin: string, e: Partial<Env>) =>
      send("/api/v1/admin/login", { method: "OPTIONS", headers: { Origin: origin } }, e);
    await expectError(await pre("https://evil.example", { ALLOWED_ORIGIN: ALLOWED }), 403, "FORBIDDEN_ORIGIN");
    await expectError(await pre(ALLOWED + ".evil.com", { ALLOWED_ORIGIN: ALLOWED }), 403, "FORBIDDEN_ORIGIN");
    await expectError(await pre(ALLOWED, {}), 403, "FORBIDDEN_ORIGIN");
  });

  it("respons sebenarnya ke origin yang diizinkan memuat header CORS; origin lain tidak", async () => {
    const e = { ALLOWED_ORIGIN: ALLOWED };
    const ok = await login(GOOD, { headers: { Origin: ALLOWED } }, e);
    expect(ok.status).toBe(200);
    expect(ok.headers.get("Access-Control-Allow-Origin")).toBe(ALLOWED);

    const s = await loginAdmin({ envOverrides: e });
    const other = await adminFetch("/api/v1/admin/session", s, { headers: { Origin: "https://evil.example" } }, e);
    expect(other.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("ADMIN_LIMITER terlampaui -> 429 sebelum menyentuh database", async () => {
    const limiter = fakeLimiter(0);
    const res = await login(GOOD, {}, { ADMIN_LIMITER: limiter, DB: brokenDb() });
    await expectError(res, 429, "RATE_LIMITED");
    expect(res.headers.get("Retry-After")).toBe("60");
    expect(limiter.keys).toEqual([DEFAULT_IP]);
  });

  it("batas laju berlaku untuk semua endpoint admin", async () => {
    for (const path of ["/api/v1/admin/session", "/api/v1/admin/status", "/api/v1/admin/pin", "/api/v1/admin/history"]) {
      const res = await send(path, {}, { ADMIN_LIMITER: fakeLimiter(0) });
      await expectError(res, 429, "RATE_LIMITED");
    }
  });

  it("preflight tidak dihitung ke batas laju", async () => {
    const res = await send(
      "/api/v1/admin/login",
      { method: "OPTIONS", headers: { Origin: ALLOWED } },
      { ALLOWED_ORIGIN: ALLOWED, ADMIN_LIMITER: fakeLimiter(0) },
    );
    expect(res.status).toBe(204);
  });
});
