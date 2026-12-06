import { describe, expect, it } from "vitest";
import {
  allowedByLimiter,
  base64UrlToBytes,
  bytesToBase64Url,
  clientIp,
  hmacSign,
  hmacVerify,
  isValidDeviceId,
  randomToken,
  sha256Hex,
  timingSafeEqualStrings,
} from "../src/lib/security";
import { fakeLimiter, throwingLimiter } from "./helpers";

describe("timingSafeEqualStrings", () => {
  it("sama / beda / beda panjang / kosong", async () => {
    expect(await timingSafeEqualStrings("abc", "abc")).toBe(true);
    expect(await timingSafeEqualStrings("abc", "abd")).toBe(false);
    expect(await timingSafeEqualStrings("abc", "abcd")).toBe(false);
    expect(await timingSafeEqualStrings("", "")).toBe(true);
    expect(await timingSafeEqualStrings("", "a")).toBe(false);
  });

  it("Unicode", async () => {
    expect(await timingSafeEqualStrings("kunci-é", "kunci-é")).toBe(true);
    expect(await timingSafeEqualStrings("kunci-é", "kunci-e")).toBe(false);
  });
});

describe("isValidDeviceId", () => {
  it.each([
    "123e4567-e89b-12d3-a456-426614174000", // UUID
    "abcdefghijklmnop", // 16
    "A".repeat(64),
    "under_score-and-dash_0123",
  ])("menerima %s", (v) => {
    expect(isValidDeviceId(v)).toBe(true);
  });

  it.each([
    [null, "null"],
    ["", "kosong"],
    ["a".repeat(15), "15 karakter"],
    ["a".repeat(65), "65 karakter"],
    ["spasi di dalam id-nya", "spasi"],
    ["id-dengan-titik.dua-belas", "titik"],
    ["id/dengan/garis-miring", "garis miring"],
    ["idyang-berisi-emoji-😀-xx", "emoji"],
    ["x".repeat(15) + "\n", "baris baru"],
  ])("menolak %j (%s)", (v) => {
    expect(isValidDeviceId(v as string | null)).toBe(false);
  });
});

describe("clientIp", () => {
  it("memakai cf-connecting-ip", () => {
    const r = new Request("https://x.test/", { headers: { "cf-connecting-ip": "198.51.100.9" } });
    expect(clientIp(r)).toBe("198.51.100.9");
  });

  it("mengabaikan X-Forwarded-For (bisa dipalsukan klien)", () => {
    const r = new Request("https://x.test/", { headers: { "x-forwarded-for": "1.2.3.4" } });
    expect(clientIp(r)).toBe("unknown");
  });
});

describe("allowedByLimiter", () => {
  it("tanpa binding: diizinkan", async () => {
    expect(await allowedByLimiter(undefined, "k")).toBe(true);
  });

  it("mengikuti keputusan limiter dan meneruskan key", async () => {
    const l = fakeLimiter(1);
    expect(await allowedByLimiter(l, "k1")).toBe(true);
    expect(await allowedByLimiter(l, "k2")).toBe(false);
    expect(l.keys).toEqual(["k1", "k2"]);
  });

  it("gagal-terbuka: limiter rusak tetap mengizinkan", async () => {
    expect(await allowedByLimiter(throwingLimiter, "k")).toBe(true);
  });
});

describe("base64url, token, hash", () => {
  it("base64url bolak-balik dan tanpa karakter + / =", () => {
    const bytes = Uint8Array.from([251, 255, 254, 0, 1, 2, 62, 63]);
    const enc = bytesToBase64Url(bytes);
    expect(enc).not.toMatch(/[+/=]/);
    expect(Array.from(base64UrlToBytes(enc))).toEqual(Array.from(bytes));
  });

  it("randomToken: panjang sesuai, unik, hanya karakter base64url", () => {
    const a = randomToken(16);
    const b = randomToken(16);
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(randomToken(24)).toMatch(/^[A-Za-z0-9_-]{32}$/);
  });

  it("sha256Hex cocok dengan vektor baku", async () => {
    expect(await sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });
});

describe("HMAC", () => {
  const SECRET = "rahasia-uji-0123456789-abcdefghijklmnop";

  it("tanda tangan valid lolos", async () => {
    const sig = await hmacSign(SECRET, "data");
    expect(await hmacVerify(SECRET, "data", sig)).toBe(true);
  });

  it("data berubah / rahasia lain / tanda tangan rusak ditolak", async () => {
    const sig = await hmacSign(SECRET, "data");
    expect(await hmacVerify(SECRET, "data!", sig)).toBe(false);
    expect(await hmacVerify(SECRET + "x", "data", sig)).toBe(false);
    expect(await hmacVerify(SECRET, "data", sig.slice(0, -2) + "AA")).toBe(false);
    expect(await hmacVerify(SECRET, "data", "%%%bukan-base64url%%%")).toBe(false);
    expect(await hmacVerify(SECRET, "data", "")).toBe(false);
  });
});
