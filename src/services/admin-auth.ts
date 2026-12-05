import {
  base64UrlToBytes,
  bytesToBase64Url,
  hmacSign,
  hmacVerify,
  randomToken,
  sha256Hex,
  timingSafeEqualStrings,
} from "../lib/security";
import type { Env } from "../types";

export const SESSION_TTL_SEC = 3_600; // 1 jam, mutlak
export const NONCE_TTL_SEC = 60;
export const LOCK_WINDOW_SEC = 900; // 15 menit
export const LOCK_MAX_FAILURES = 8;
const MIN_SECRET_LENGTH = 32;
const IDENTIFIER_PATTERN = /^[A-Za-z0-9 ._-]{1,32}$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{16,64}$/;

export interface AdminConfig {
  token: string;
  secret: string;
  /** false hanya bila ENVIRONMENT=development (uji lokal lewat http). Produksi selalu true. */
  secure: boolean;
}

export interface Session {
  sub: string; // identitas admin (label), untuk audit
  sid: string;
  csrf: string;
  iat: number;
  exp: number;
}

/** Konfigurasi admin; null bila rahasia belum diatur atau terlalu pendek (gagal tertutup). */
export function getAdminConfig(env: Env): AdminConfig | null {
  const token = env.ADMIN_TOKEN ?? "";
  const secret = env.SESSION_SECRET ?? "";
  if (token.length < MIN_SECRET_LENGTH || secret.length < MIN_SECRET_LENGTH) return null;
  return { token, secret, secure: env.ENVIRONMENT !== "development" };
}

export function isValidIdentifier(value: unknown): value is string {
  return typeof value === "string" && IDENTIFIER_PATTERN.test(value);
}

// ---------- sesi (cookie bertanda tangan, tanpa state di database) ----------
export function cookieName(cfg: AdminConfig): string {
  return cfg.secure ? "__Host-admin_session" : "admin_session";
}

export function buildSetCookie(cfg: AdminConfig, value: string, maxAgeSec: number): string {
  return (
    `${cookieName(cfg)}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}` +
    (cfg.secure ? "; Secure" : "")
  );
}

function getCookie(header: string | null, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return rest.join("=");
  }
  return null;
}

export async function createSession(cfg: AdminConfig, identifier: string, nowSec: number) {
  const session: Session = {
    sub: identifier,
    sid: randomToken(12),
    csrf: randomToken(24),
    iat: nowSec,
    exp: nowSec + SESSION_TTL_SEC,
  };
  const payload = bytesToBase64Url(new TextEncoder().encode(JSON.stringify({ v: 1, ...session })));
  const signature = await hmacSign(cfg.secret, payload);
  return { session, cookieValue: `${payload}.${signature}` };
}

export async function readSession(cfg: AdminConfig, request: Request, nowSec: number): Promise<Session | null> {
  const raw = getCookie(request.headers.get("Cookie"), cookieName(cfg));
  if (!raw) return null;
  const parts = raw.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
  const [payload, signature] = parts as [string, string];
  if (!(await hmacVerify(cfg.secret, payload, signature))) return null;
  try {
    const o = JSON.parse(new TextDecoder().decode(base64UrlToBytes(payload))) as Record<string, unknown>;
    if (
      o.v !== 1 ||
      !isValidIdentifier(o.sub) ||
      typeof o.sid !== "string" ||
      typeof o.csrf !== "string" ||
      typeof o.iat !== "number" ||
      typeof o.exp !== "number" ||
      o.exp <= nowSec
    ) {
      return null;
    }
    return { sub: o.sub, sid: o.sid, csrf: o.csrf, iat: o.iat, exp: o.exp };
  } catch {
    return null;
  }
}

// ---------- token admin ----------
export function verifyAdminToken(cfg: AdminConfig, candidate: string): Promise<boolean> {
  return timingSafeEqualStrings(candidate, cfg.token);
}

// ---------- anti brute force (per IP, disimpan sebagai hash) ----------
export async function ipKeyHash(cfg: AdminConfig, ip: string): Promise<string> {
  return (await hmacSign(cfg.secret, `ip:${ip}`)).slice(0, 32);
}

/** Detik tersisa sampai boleh mencoba lagi; 0 bila tidak terkunci. */
export async function lockoutRemainingSec(env: Env, keyHash: string, nowSec: number): Promise<number> {
  const { results } = await env.DB.prepare(
    `SELECT attempted_at FROM auth_attempts
      WHERE scope = 'admin_login' AND key_hash = ?1 AND success = 0 AND attempted_at > ?2
      ORDER BY attempted_at DESC LIMIT ?3`,
  )
    .bind(keyHash, nowSec - LOCK_WINDOW_SEC, LOCK_MAX_FAILURES)
    .all<{ attempted_at: number }>();
  if (results.length < LOCK_MAX_FAILURES) return 0;
  const oldestInWindow = results[LOCK_MAX_FAILURES - 1]!.attempted_at;
  return Math.max(oldestInWindow + LOCK_WINDOW_SEC - nowSec, 1);
}

export async function recordLoginAttempt(env: Env, keyHash: string, success: boolean, nowSec: number): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO auth_attempts (scope, key_hash, attempted_at, success) VALUES ('admin_login', ?1, ?2, ?3)",
  )
    .bind(keyHash, nowSec, success ? 1 : 0)
    .run();
}

// ---------- nonce sekali pakai (anti-replay) ----------
export async function issueNonce(env: Env, nowSec: number): Promise<{ nonce: string; expiresAt: number }> {
  const nonce = randomToken(16);
  const expiresAt = nowSec + NONCE_TTL_SEC;
  await env.DB.prepare("INSERT INTO admin_nonces (nonce_hash, created_at, expires_at) VALUES (?1, ?2, ?3)")
    .bind(await sha256Hex(nonce), nowSec, expiresAt)
    .run();
  return { nonce, expiresAt };
}

/** Pakai nonce tepat satu kali (atomik). True hanya bila nonce valid, belum dipakai, dan belum kedaluwarsa. */
export async function consumeNonce(env: Env, nonce: unknown, nowSec: number): Promise<boolean> {
  if (typeof nonce !== "string" || !NONCE_PATTERN.test(nonce)) return false;
  const result = await env.DB.prepare(
    "UPDATE admin_nonces SET used_at = ?2 WHERE nonce_hash = ?1 AND used_at IS NULL AND expires_at > ?2",
  )
    .bind(await sha256Hex(nonce), nowSec)
    .run();
  return result.meta.changes === 1;
}
