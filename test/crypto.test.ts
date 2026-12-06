import { afterEach, describe, expect, it, vi } from "vitest";
import {
  PBKDF2_ITERATIONS,
  base64ToBytes,
  buildPinRecord,
  bytesToBase64,
  decryptPin,
  encryptPin,
  generatePin,
  hashPin,
  isWeakPin,
} from "../src/lib/crypto";
import { TEST_SECRETS } from "./helpers";

const KEY = TEST_SECRETS.PIN_ENC_KEY;
const OTHER_KEY = btoa(String.fromCharCode(...new Array<number>(32).fill(9)));

afterEach(() => {
  vi.restoreAllMocks();
});

describe("isWeakPin", () => {
  it.each([
    ["111111", "satu digit berulang"],
    ["123456", "urutan naik"],
    ["654321", "urutan turun"],
    ["987612", "urutan turun 4 di awal"],
    ["451234", "urutan naik 4 di akhir"],
    ["121212", "blok 2 digit berulang"],
    ["123123", "blok 3 digit berulang"],
    ["123321", "palindrom"],
    ["112233", "hanya 3 digit unik"],
    ["000000", "nol semua"],
  ])("menolak %s (%s)", (pin) => {
    expect(isWeakPin(pin)).toBe(true);
  });

  it.each(["482915", "135797", "907246", "019283", "384065"])("menerima %s", (pin) => {
    expect(isWeakPin(pin)).toBe(false);
  });

  it("urutan 3 digit masih boleh (batasnya 4+)", () => {
    expect(isWeakPin("123907")).toBe(false);
  });
});

describe("generatePin", () => {
  it("selalu 6 digit angka dan tidak lemah", () => {
    for (let i = 0; i < 500; i++) {
      const pin = generatePin();
      expect(pin).toMatch(/^\d{6}$/);
      expect(isWeakPin(pin)).toBe(false);
    }
  });

  it("beragam (bukan nilai tetap)", () => {
    const seen = new Set(Array.from({ length: 200 }, () => generatePin()));
    expect(seen.size).toBeGreaterThan(150);
  });

  it("mempertahankan nol di depan", () => {
    // v % 1_000_000 = 29_381 -> "029381"
    const spy = vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(((arr: Uint32Array) => {
      arr[0] = 29_381;
      return arr;
    }) as never);
    expect(generatePin()).toBe("029381");
    spy.mockRestore();
  });

  it("rejection sampling: nilai >= 4.294.000.000 dibuang (tanpa modulo bias)", () => {
    const values = [4_294_000_000, 4_294_967_295, 482_915]; // dua pertama ditolak
    let call = 0;
    const spy = vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(((arr: Uint32Array) => {
      arr[0] = values[call++]!;
      return arr;
    }) as never);
    expect(generatePin()).toBe("482915");
    expect(call).toBe(3);
    spy.mockRestore();
  });

  it("PIN lemah dari generator dibuang lalu diulang", () => {
    const values = [111_111, 123_456, 482_915];
    let call = 0;
    const spy = vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(((arr: Uint32Array) => {
      arr[0] = values[call++]!;
      return arr;
    }) as never);
    expect(generatePin()).toBe("482915");
    spy.mockRestore();
  });

  it("gagal tertutup bila generator terus menghasilkan nilai ditolak", () => {
    const spy = vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(((arr: Uint32Array) => {
      arr[0] = 111_111;
      return arr;
    }) as never);
    expect(() => generatePin()).toThrow("PIN_GENERATION_FAILED");
    spy.mockRestore();
  });
});

describe("base64", () => {
  it("bolak-balik untuk semua nilai byte", () => {
    const bytes = new Uint8Array(256).map((_, i) => i);
    expect(Array.from(base64ToBytes(bytesToBase64(bytes)))).toEqual(Array.from(bytes));
  });
});

describe("AES-256-GCM", () => {
  const AAD = "2026-12-06:0";

  it("enkripsi lalu dekripsi mengembalikan PIN", async () => {
    const token = await encryptPin("482915", KEY, AAD);
    expect(token.startsWith("v1.")).toBe(true);
    expect(await decryptPin(token, KEY, AAD)).toBe("482915");
  });

  it("ciphertext tidak memuat PIN polos", async () => {
    const token = await encryptPin("482915", KEY, AAD);
    expect(token).not.toContain("482915");
  });

  it("IV acak: PIN sama menghasilkan ciphertext berbeda", async () => {
    const a = await encryptPin("482915", KEY, AAD);
    const b = await encryptPin("482915", KEY, AAD);
    expect(a).not.toBe(b);
  });

  it("AAD berbeda ditolak (ciphertext tidak bisa dipindah ke baris lain)", async () => {
    const token = await encryptPin("482915", KEY, "2026-12-06:0");
    await expect(decryptPin(token, KEY, "2026-12-06:1")).rejects.toThrow();
    await expect(decryptPin(token, KEY, "2026-12-07:0")).rejects.toThrow();
  });

  it("kunci berbeda ditolak", async () => {
    const token = await encryptPin("482915", KEY, AAD);
    await expect(decryptPin(token, OTHER_KEY, AAD)).rejects.toThrow();
  });

  it("ciphertext yang diubah satu bit ditolak (autentikasi GCM)", async () => {
    const token = await encryptPin("482915", KEY, AAD);
    const raw = base64ToBytes(token.slice(3));
    raw[raw.length - 1] = raw[raw.length - 1]! ^ 1;
    await expect(decryptPin(`v1.${bytesToBase64(raw)}`, KEY, AAD)).rejects.toThrow();
  });

  it.each(["", "v1.", "v2.AAAA", "tanpa-titik", "v1.AAAA"])("format ciphertext tidak valid: %j", async (bad) => {
    await expect(decryptPin(bad, KEY, AAD)).rejects.toThrow();
  });

  it("versi selain v1 ditolak dengan kode khusus", async () => {
    await expect(decryptPin("v2.AAAAAAAAAAAAAAAAAAAAAAAA", KEY, AAD)).rejects.toThrow("PIN_CIPHERTEXT_INVALID");
  });

  it.each([
    ["kosong", ""],
    ["bukan base64", "%%%bukan-base64%%%"],
    ["terlalu pendek (16 byte)", btoa("x".repeat(16))],
    ["terlalu panjang (33 byte)", btoa("x".repeat(33))],
  ])("kunci tidak valid (%s) -> PIN_ENC_KEY_INVALID", async (_label, key) => {
    await expect(encryptPin("482915", key, AAD)).rejects.toThrow("PIN_ENC_KEY_INVALID");
  });
});

describe("PBKDF2-HMAC-SHA256", () => {
  // Vektor dihitung dengan Python hashlib.pbkdf2_hmac('sha256', b'482915', bytes(range(1, 17)), 100000, 32).
  const SALT = Uint8Array.from({ length: 16 }, (_, i) => i + 1);
  const SALT_B64 = "AQIDBAUGBwgJCgsMDQ4PEA==";
  const HASH_B64 = "8R4Ia68C99qtRtJLOgEhgLgGVo4bDQtiGqHhV/KXwqs=";

  it("cocok dengan test vector (acuan implementasi aplikasi Android)", async () => {
    expect(bytesToBase64(SALT)).toBe(SALT_B64);
    expect(await hashPin("482915", SALT, 100_000)).toBe(HASH_B64);
  });

  it("iterasi bawaan 100.000 dan keluaran 32 byte", async () => {
    expect(PBKDF2_ITERATIONS).toBe(100_000);
    expect(await hashPin("482915", SALT)).toBe(HASH_B64);
    expect(base64ToBytes(HASH_B64).length).toBe(32);
  });

  it("PIN atau salt berbeda menghasilkan hash berbeda", async () => {
    const other = SALT.slice();
    other[0] = 99;
    expect(await hashPin("482916", SALT)).not.toBe(HASH_B64);
    expect(await hashPin("482915", other)).not.toBe(HASH_B64);
  });
});

describe("buildPinRecord", () => {
  it("menghasilkan bahan penyimpanan yang konsisten", async () => {
    const rec = await buildPinRecord("482915", KEY, "2026-12-06:0");
    expect(rec.iterations).toBe(100_000);
    expect(base64ToBytes(rec.salt).length).toBe(16);
    expect(base64ToBytes(rec.pin_hash).length).toBe(32);
    expect(await decryptPin(rec.pin_encrypted, KEY, "2026-12-06:0")).toBe("482915");
    expect(await hashPin("482915", base64ToBytes(rec.salt), rec.iterations)).toBe(rec.pin_hash);
  });

  it("tidak ada kolom yang berisi PIN polos", async () => {
    const rec = await buildPinRecord("482915", KEY, "2026-12-06:0");
    for (const v of Object.values(rec)) expect(String(v)).not.toContain("482915");
  });

  it("salt acak per PIN", async () => {
    const a = await buildPinRecord("482915", KEY, "2026-12-06:0");
    const b = await buildPinRecord("482915", KEY, "2026-12-06:0");
    expect(a.salt).not.toBe(b.salt);
    expect(a.pin_hash).not.toBe(b.pin_hash);
  });
});
