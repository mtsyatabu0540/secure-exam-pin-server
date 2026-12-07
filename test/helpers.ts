import { env } from "cloudflare:workers";
import { expect } from "vitest";
import worker from "../src/index";
import { buildPinRecord } from "../src/lib/crypto";
import { wibDateKey } from "../src/lib/time";
import { createSession, cookieName, getAdminConfig, type AdminConfig } from "../src/services/admin-auth";
import type { Env } from "../src/types";

// Nilai tes saja. Bukan rahasia produksi.
export const TEST_SECRETS = {
  // 32 byte (0x07 x32), base64
  PIN_ENC_KEY: btoa(String.fromCharCode(...new Array<number>(32).fill(7))),
  APP_API_KEY: "test-app-key-0123456789",
  ADMIN_TOKEN: "test-admin-token-0123456789-abcdefghij",
  SESSION_SECRET: "test-session-secret-0123456789-abcdefghij",
};

export const ORIGIN = "https://pin.test";
export const DEFAULT_IP = "203.0.113.7";
export const DEVICE_ID = "device-test-0123456789";
export const DAY = 86_400;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Json = any;

export const nowSec = (): number => Math.floor(Date.now() / 1000);

export function makeEnv(overrides: Partial<Env> = {}): Env {
  return { DB: env.DB, ...TEST_SECRETS, ...overrides } as Env;
}

export function adminCfg(overrides: Partial<AdminConfig> = {}): AdminConfig {
  return { ...getAdminConfig(makeEnv())!, ...overrides };
}

export function execCtx(): ExecutionContext {
  return { waitUntil() {}, passThroughOnException() {}, props: {} } as unknown as ExecutionContext;
}

export const json = (res: Response): Promise<Json> => res.json() as Promise<Json>;

// ---------- database ----------
export async function resetDb(): Promise<void> {
  await env.DB.batch([
    env.DB.prepare("DELETE FROM pin_rotation_logs"),
    env.DB.prepare("DELETE FROM pin_settings"),
    env.DB.prepare("DELETE FROM admin_nonces"),
    env.DB.prepare("DELETE FROM auth_attempts"),
  ]);
}

export async function count(table: string): Promise<number> {
  const r = await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first<{ n: number }>();
  return r!.n;
}

export async function allPins(): Promise<Json[]> {
  const { results } = await env.DB.prepare("SELECT * FROM pin_settings ORDER BY id").all();
  return results as Json[];
}

export async function allLogs(): Promise<Json[]> {
  const { results } = await env.DB.prepare("SELECT * FROM pin_rotation_logs ORDER BY id").all();
  return results as Json[];
}

export async function allAttempts(): Promise<Json[]> {
  const { results } = await env.DB.prepare("SELECT * FROM auth_attempts ORDER BY id").all();
  return results as Json[];
}

export interface SeedPin {
  periodKey?: string;
  sequence?: number;
  type?: "auto" | "emergency";
  status?: "active" | "superseded" | "expired";
  issuedAt?: number;
  expiresAt?: number;
  supersededAt?: number;
  pin?: string;
}

/** Menyisipkan satu PIN dengan bentuk yang sama seperti buatan layanan. Bila 'active', PIN aktif lain di-supersede dulu. */
export async function seedPin(o: SeedPin = {}) {
  const now = nowSec();
  const periodKey = o.periodKey ?? wibDateKey(new Date());
  const type = o.type ?? "auto";
  const sequence = o.sequence ?? (type === "auto" ? 0 : 1);
  const status = o.status ?? "active";
  const issuedAt = o.issuedAt ?? now - 3600;
  const expiresAt = o.expiresAt ?? now + 7200;
  const pin = o.pin ?? "482915";
  const rec = await buildPinRecord(pin, TEST_SECRETS.PIN_ENC_KEY, `${periodKey}:${sequence}`);

  if (status === "active") {
    await env.DB.prepare(
      "UPDATE pin_settings SET status = 'superseded', superseded_at = ?1 WHERE status = 'active'",
    )
      .bind(issuedAt)
      .run();
  }
  const res = await env.DB.prepare(
    `INSERT INTO pin_settings
       (period_key, sequence, pin_encrypted, pin_hash, salt, iterations, issued_at, expires_at,
        rotation_type, status, superseded_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)`,
  )
    .bind(
      periodKey,
      sequence,
      rec.pin_encrypted,
      rec.pin_hash,
      rec.salt,
      rec.iterations,
      issuedAt,
      expiresAt,
      type,
      status,
      status === "superseded" ? (o.supersededAt ?? issuedAt + 1) : null,
    )
    .run();
  return { id: res.meta.last_row_id, pin, periodKey, sequence, issuedAt, expiresAt, rec };
}

export async function seedLog(o: {
  type?: "auto" | "emergency";
  status?: "success" | "failed" | "skipped";
  createdAt?: number;
  admin?: string | null;
  description?: string | null;
  pinSettingId?: number | null;
}): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO pin_rotation_logs (rotation_type, created_at, admin_identifier, status, description, pin_setting_id)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
  )
    .bind(
      o.type ?? "auto",
      o.createdAt ?? nowSec(),
      o.admin ?? null,
      o.status ?? "success",
      o.description ?? null,
      o.pinSettingId ?? null,
    )
    .run();
}

// ---------- double ----------
/** Database yang selalu gagal; pesan error sengaja berisi kata kunci untuk memastikan tidak bocor ke respons. */
export function brokenDb(): D1Database {
  const boom = (): never => {
    throw new Error("boom-rahasia-internal");
  };
  return { prepare: boom, batch: boom, exec: boom, dump: boom, withSession: boom } as unknown as D1Database;
}

/** D1 asli, tetapi batch() pertama didahului `beforeBatch` (mensimulasikan proses lain yang menyela). */
export function racingDb(real: D1Database, beforeBatch: () => Promise<void>): D1Database {
  let fired = false;
  return {
    prepare: (q: string) => real.prepare(q),
    batch: async (statements: D1PreparedStatement[]) => {
      if (!fired) {
        fired = true;
        await beforeBatch();
      }
      return real.batch(statements);
    },
  } as unknown as D1Database;
}

/** D1 asli, tetapi batch() selalu gagal. */
export function failingBatchDb(real: D1Database): D1Database {
  return {
    prepare: (q: string) => real.prepare(q),
    batch: async () => {
      throw new Error("boom-rahasia-internal");
    },
  } as unknown as D1Database;
}

export interface FakeLimiter extends RateLimit {
  keys: string[];
}

/** Limiter palsu: mengizinkan `allow` panggilan pertama, sisanya ditolak. Mencatat key yang dipakai. */
export function fakeLimiter(allow = Number.POSITIVE_INFINITY): FakeLimiter {
  const keys: string[] = [];
  return {
    keys,
    async limit({ key }: { key: string }) {
      keys.push(key);
      return { success: keys.length <= allow };
    },
  } as FakeLimiter;
}

export const throwingLimiter: RateLimit = {
  async limit() {
    throw new Error("limiter rusak");
  },
} as RateLimit;

// ---------- permintaan HTTP ----------
export async function send(
  path: string,
  init: { method?: string; headers?: Record<string, string | undefined>; body?: string } = {},
  envOverrides: Partial<Env> = {},
): Promise<Response> {
  const headers = new Headers();
  headers.set("cf-connecting-ip", DEFAULT_IP);
  for (const [k, v] of Object.entries(init.headers ?? {})) {
    if (v === undefined) headers.delete(k);
    else headers.set(k, v);
  }
  const req = new Request(ORIGIN + path, { method: init.method ?? "GET", headers, body: init.body });
  return worker.fetch(req, makeEnv(envOverrides), execCtx());
}

export function pinRequest(
  o: { method?: string; headers?: Record<string, string | undefined> } = {},
  envOverrides: Partial<Env> = {},
): Promise<Response> {
  return send(
    "/api/v1/pin/current",
    {
      method: o.method ?? "GET",
      headers: { "X-App-Key": TEST_SECRETS.APP_API_KEY, "X-Device-Id": DEVICE_ID, ...o.headers },
    },
    envOverrides,
  );
}

export interface AdminSession {
  cookie: string;
  csrf: string;
}

export async function loginAdmin(
  o: { ip?: string; identifier?: string; envOverrides?: Partial<Env> } = {},
): Promise<AdminSession> {
  const res = await send(
    "/api/v1/admin/login",
    {
      method: "POST",
      headers: { "Content-Type": "application/json", "cf-connecting-ip": o.ip ?? DEFAULT_IP },
      body: JSON.stringify({ token: TEST_SECRETS.ADMIN_TOKEN, ...(o.identifier ? { identifier: o.identifier } : {}) }),
    },
    o.envOverrides,
  );
  expect(res.status).toBe(200);
  const cookie = res.headers.get("Set-Cookie")!.split(";")[0]!;
  const body = await json(res);
  return { cookie, csrf: body.csrf_token as string };
}

export function adminFetch(
  path: string,
  session: AdminSession | null,
  o: {
    method?: string;
    body?: unknown;
    rawBody?: string;
    csrf?: boolean | string;
    ip?: string;
    headers?: Record<string, string | undefined>;
  } = {},
  envOverrides: Partial<Env> = {},
): Promise<Response> {
  const method = o.method ?? "GET";
  const headers: Record<string, string | undefined> = { "cf-connecting-ip": o.ip ?? DEFAULT_IP };
  if (session) headers.Cookie = session.cookie;
  if (session && method === "POST" && o.csrf !== false) {
    headers["X-CSRF-Token"] = typeof o.csrf === "string" ? o.csrf : session.csrf;
  }
  const body = o.rawBody ?? (o.body !== undefined ? JSON.stringify(o.body) : undefined);
  if (body !== undefined) headers["Content-Type"] = "application/json";
  return send(path, { method, headers: { ...headers, ...o.headers }, body }, envOverrides);
}

export async function getNonce(session: AdminSession, envOverrides: Partial<Env> = {}): Promise<string> {
  const res = await adminFetch("/api/v1/admin/nonce", session, { method: "POST" }, envOverrides);
  expect(res.status).toBe(200);
  return (await json(res)).nonce as string;
}

export async function emergencyRotate(
  session: AdminSession,
  o: {
    token?: string;
    nonce?: string;
    reason?: unknown;
    ip?: string;
    rawBody?: string;
    envOverrides?: Partial<Env>;
  } = {},
): Promise<Response> {
  const nonce = o.nonce ?? (await getNonce(session, o.envOverrides));
  const body: Record<string, unknown> = { token: o.token ?? TEST_SECRETS.ADMIN_TOKEN, nonce };
  if (o.reason !== undefined) body.reason = o.reason;
  return adminFetch(
    "/api/v1/admin/emergency-rotate",
    session,
    { method: "POST", body, rawBody: o.rawBody, ip: o.ip },
    o.envOverrides,
  );
}

/** Cookie sesi buatan sendiri (untuk menguji sesi kedaluwarsa, rahasia lain, dsb). */
export async function forgeSession(o: { secret?: string; issuedAtSec?: number; identifier?: string } = {}) {
  const cfg = adminCfg(o.secret ? { secret: o.secret } : {});
  const { session, cookieValue } = await createSession(cfg, o.identifier ?? "admin", o.issuedAtSec ?? nowSec());
  return { cookieValue, cookie: `${cookieName(cfg)}=${cookieValue}`, csrf: session.csrf, session };
}

/** Ubah satu karakter di tengah tanda tangan cookie. Karakter terakhir base64url sebagian bitnya tidak terpakai, jangan diubah. */
export function tamperCookie(cookie: string): string {
  const i = cookie.lastIndexOf(".") + 1;
  return cookie.slice(0, i) + (cookie[i] === "A" ? "B" : "A") + cookie.slice(i + 1);
}
