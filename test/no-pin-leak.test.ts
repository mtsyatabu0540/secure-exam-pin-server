import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ensureDailyPin } from "../src/services/pin-rotation";
import { adminFetch, emergencyRotate, json, loginAdmin, makeEnv, pinRequest, seedLog } from "./helpers";

// PIN tidak boleh muncul di mana pun selain tempat yang memang menampilkannya
// (GET /admin/pin untuk admin) dan kolom terenkripsi/hash di D1.
const METHODS = ["log", "info", "warn", "error", "debug"] as const;
let spies: ReturnType<typeof vi.spyOn>[] = [];

beforeEach(() => {
  spies = METHODS.map((m) => vi.spyOn(console, m).mockImplementation(() => {}));
});
afterEach(() => {
  vi.restoreAllMocks();
});

const consoleOutput = (): string => JSON.stringify(spies.flatMap((s) => s.mock.calls));

describe("PIN tidak bocor", () => {
  it("alur lengkap: cron -> aplikasi -> admin -> darurat -> riwayat", async () => {
    await ensureDailyPin(makeEnv(), new Date());
    const s = await loginAdmin();

    const pin1 = (await json(await adminFetch("/api/v1/admin/pin", s))).pin as string;
    expect(pin1).toMatch(/^\d{6}$/);

    const publicTexts: string[] = [];
    const capture = async (res: Response) => publicTexts.push(await res.text());

    await capture(await pinRequest());
    await capture(await adminFetch("/api/v1/admin/status", s));

    const rot = await emergencyRotate(s, { reason: "uji kebocoran" });
    expect(rot.status).toBe(200);
    await capture(rot);

    const pin2 = (await json(await adminFetch("/api/v1/admin/pin", s))).pin as string;
    expect(pin2).toMatch(/^\d{6}$/);

    await capture(await pinRequest());
    await capture(await adminFetch("/api/v1/admin/history?limit=100", s));

    // salah token + kegagalan juga tidak boleh membocorkan PIN
    await capture(await emergencyRotate(s, { token: "salah" }));

    for (const text of publicTexts) {
      expect(text).not.toContain(pin1);
      expect(text).not.toContain(pin2);
    }

    // console
    const out = consoleOutput();
    expect(out).not.toContain(pin1);
    expect(out).not.toContain(pin2);

    // database: PIN polos tidak ada di kolom mana pun
    const dump = JSON.stringify([
      (await env.DB.prepare("SELECT * FROM pin_settings").all()).results,
      (await env.DB.prepare("SELECT * FROM pin_rotation_logs").all()).results,
      (await env.DB.prepare("SELECT * FROM auth_attempts").all()).results,
      (await env.DB.prepare("SELECT * FROM admin_nonces").all()).results,
    ]);
    expect(dump).not.toContain(pin1);
    expect(dump).not.toContain(pin2);
  });

  it("jalur kegagalan tidak mencetak rahasia ke console", async () => {
    await expect(ensureDailyPin(makeEnv({ PIN_ENC_KEY: "kunci-rahasia-salah" }), new Date())).rejects.toThrow();
    await pinRequest({}, { APP_API_KEY: "" });
    await seedLog({});
    const out = consoleOutput();
    expect(out).not.toContain("kunci-rahasia-salah");
    expect(out).not.toContain("test-admin-token");
    expect(out).not.toContain("test-session-secret");
    expect(out).not.toContain("test-app-key");
  });
});
