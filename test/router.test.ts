import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { wibDateKey } from "../src/lib/time";
import {
  DEVICE_ID,
  ORIGIN,
  TEST_SECRETS,
  allPins,
  count,
  execCtx,
  json,
  makeEnv,
  pinRequest,
  send,
} from "./helpers";

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const controller = (): ScheduledController =>
  ({ scheduledTime: Date.now(), cron: "0 17 * * *", noRetry() {} }) as unknown as ScheduledController;

describe("routing dasar", () => {
  it("/ -> 302 ke /admin/ tanpa cache", async () => {
    const res = await send("/");
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("/admin/");
    expect(res.headers.get("Cache-Control")).toBe("no-store");
  });

  it("health check publik: tanpa data PIN, tanpa menyentuh database", async () => {
    const res = await send("/api/v1/health");
    expect(res.status).toBe(200);
    const body = await json(res);
    expect(body).toMatchObject({ success: true, status: "ok", service: "secure-exam-pin-server", timezone: "Asia/Jakarta" });
    expect(body.server_time).toMatch(/\+07:00$/);
    expect(body.server_time_utc).toMatch(/Z$/);
    expect(Object.keys(body).some((k) => k.includes("pin"))).toBe(false);
    expect(await count("pin_settings")).toBe(0);
  });

  it("garis miring di akhir path diabaikan", async () => {
    expect((await send("/api/v1/health/")).status).toBe(200);
  });

  it("health: metode selain GET -> 405", async () => {
    const res = await send("/api/v1/health", { method: "POST" });
    expect(res.status).toBe(405);
    expect(res.headers.get("Allow")).toBe("GET");
  });

  it.each(["/api", "/api/v1", "/api/v1/pin", "/api/v1/pin/other", "/admin-api", "/.env", "/wrangler.toml"])(
    "%s -> 404 generik",
    async (path) => {
      const res = await send(path);
      expect(res.status).toBe(404);
      expect(await json(res)).toEqual({
        success: false,
        error: { code: "NOT_FOUND", message: "Endpoint tidak ditemukan." },
      });
    },
  );

  it("endpoint admin yang tidak ada -> 404", async () => {
    const res = await send("/api/v1/admin/tidak-ada");
    expect(res.status).toBe(404);
    expect((await json(res)).error.code).toBe("NOT_FOUND");
  });
});

describe("header keamanan pada respons JSON", () => {
  it.each(["/api/v1/health", "/api/v1/tidak-ada", "/api/v1/pin/current"])("%s", async (path) => {
    const res = await send(path);
    const h = res.headers;
    expect(h.get("Content-Type")).toBe("application/json; charset=utf-8");
    expect(h.get("Cache-Control")).toBe("no-store");
    expect(h.get("X-Content-Type-Options")).toBe("nosniff");
    expect(h.get("Referrer-Policy")).toBe("no-referrer");
    expect(h.get("X-Frame-Options")).toBe("DENY");
    expect(h.get("Content-Security-Policy")).toBe("default-src 'none'; frame-ancestors 'none'");
    expect(h.get("Strict-Transport-Security")).toContain("max-age=");
  });
});

describe("kegagalan tak terduga", () => {
  it("exception yang lolos -> 500 generik tanpa stack trace atau pesan asli", async () => {
    const hostile = new Proxy(makeEnv(), {
      get(target, prop, receiver) {
        if (prop === "APP_API_KEY") throw new Error("boom-rahasia-internal");
        return Reflect.get(target, prop, receiver);
      },
    });
    const req = new Request(`${ORIGIN}/api/v1/pin/current`, {
      headers: { "X-App-Key": TEST_SECRETS.APP_API_KEY, "X-Device-Id": DEVICE_ID },
    });
    const res = await worker.fetch(req, hostile, execCtx());
    expect(res.status).toBe(500);
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({
      success: false,
      error: { code: "INTERNAL_ERROR", message: "Terjadi kesalahan pada server." },
    });
    expect(text).not.toContain("boom");
    expect(text).not.toMatch(/stack|at \w+ \(/i);
  });
});

describe("scheduled() (Cron Trigger)", () => {
  it("membuat PIN hari ini, dan siap dilayani ke aplikasi siswa", async () => {
    await worker.scheduled(controller(), makeEnv());
    const pins = await allPins();
    expect(pins).toHaveLength(1);
    expect(pins[0]).toMatchObject({ period_key: wibDateKey(new Date()), status: "active", rotation_type: "auto" });

    const res = await pinRequest();
    expect(res.status).toBe(200);
    expect((await json(res)).pin_version).toBe(pins[0].id);
  });

  it("idempoten: dijalankan berulang tidak menambah PIN", async () => {
    await worker.scheduled(controller(), makeEnv());
    await worker.scheduled(controller(), makeEnv());
    await worker.scheduled(controller(), makeEnv());
    expect(await allPins()).toHaveLength(1);
  });

  it("gagal -> melempar error generik supaya run ditandai gagal di Cloudflare", async () => {
    await expect(worker.scheduled(controller(), makeEnv({ PIN_ENC_KEY: "pendek" }))).rejects.toThrow("CONFIG_ERROR");
    expect(await allPins()).toHaveLength(0);
  });
});
