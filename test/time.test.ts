import { describe, expect, it } from "vitest";
import { TIMEZONE, toUtcIso, toWibIso, wibDateKey, wibDayStartSec } from "../src/lib/time";

const utc = (iso: string): Date => new Date(iso);
const sec = (iso: string): number => Date.parse(iso) / 1000;

describe("zona waktu WIB", () => {
  it("zona waktu proyek Asia/Jakarta", () => {
    expect(TIMEZONE).toBe("Asia/Jakarta");
  });

  it("toWibIso menambah 7 jam dan memberi akhiran +07:00", () => {
    expect(toWibIso(utc("2026-12-05T17:00:00Z"))).toBe("2026-12-06T00:00:00+07:00");
    expect(toWibIso(utc("2026-12-06T03:30:15Z"))).toBe("2026-12-06T10:30:15+07:00");
  });

  it("toWibIso membuang milidetik", () => {
    expect(toWibIso(utc("2026-12-06T03:30:15.999Z"))).toBe("2026-12-06T10:30:15+07:00");
  });

  it("toUtcIso", () => {
    expect(toUtcIso(utc("2026-12-06T03:30:15.123Z"))).toBe("2026-12-06T03:30:15Z");
  });
});

describe("wibDateKey (period_key)", () => {
  it("16.59.59 UTC masih tanggal WIB yang sama", () => {
    expect(wibDateKey(utc("2026-12-05T16:59:59Z"))).toBe("2026-12-05");
  });

  it("17.00.00 UTC = 00.00 WIB, tanggal berganti", () => {
    expect(wibDateKey(utc("2026-12-05T17:00:00Z"))).toBe("2026-12-06");
  });

  it("pergantian akhir bulan dan akhir tahun", () => {
    expect(wibDateKey(utc("2026-12-31T17:00:00Z"))).toBe("2027-01-01");
    expect(wibDateKey(utc("2026-12-31T16:59:59Z"))).toBe("2026-12-31");
    expect(wibDateKey(utc("2026-02-28T17:00:00Z"))).toBe("2026-03-01");
  });

  it("tahun kabisat", () => {
    expect(wibDateKey(utc("2028-02-28T17:00:00Z"))).toBe("2028-02-29");
  });
});

describe("wibDayStartSec", () => {
  it("pukul 10.00 WIB -> 00.00 WIB hari itu (17.00 UTC hari sebelumnya)", () => {
    expect(wibDayStartSec(utc("2026-12-06T03:00:00Z"))).toBe(sec("2026-12-05T17:00:00Z"));
  });

  it("tepat 00.00 WIB menghasilkan dirinya sendiri", () => {
    expect(wibDayStartSec(utc("2026-12-05T17:00:00Z"))).toBe(sec("2026-12-05T17:00:00Z"));
  });

  it("satu detik sebelum 00.00 WIB masih hari sebelumnya", () => {
    expect(wibDayStartSec(utc("2026-12-05T16:59:59Z"))).toBe(sec("2026-12-04T17:00:00Z"));
  });

  it("selalu kelipatan 24 jam dari 17.00 UTC", () => {
    for (const iso of ["2026-01-01T00:00:00Z", "2026-06-15T12:34:56Z", "2026-12-31T23:59:59Z"]) {
      expect((wibDayStartSec(utc(iso)) - 17 * 3600) % 86_400).toBe(0);
    }
  });

  it("konsisten dengan wibDateKey: awal hari jatuh pada tanggal yang sama", () => {
    const now = utc("2026-12-06T03:00:00Z");
    const start = new Date(wibDayStartSec(now) * 1000);
    expect(wibDateKey(start)).toBe(wibDateKey(now));
    expect(wibDateKey(new Date(start.getTime() - 1000))).not.toBe(wibDateKey(now));
  });
});
