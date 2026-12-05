import { forbiddenOrigin, originAllowed, requireAdmin } from "../middleware/admin-guard";
import { errorResponse, jsonResponse } from "../lib/response";
import { clientIp } from "../lib/security";
import { toWibIso } from "../lib/time";
import {
  buildSetCookie,
  createSession,
  getAdminConfig,
  ipKeyHash,
  isValidIdentifier,
  issueNonce,
  lockoutRemainingSec,
  recordLoginAttempt,
  SESSION_TTL_SEC,
  verifyAdminToken,
} from "../services/admin-auth";
import type { Env } from "../types";

const MAX_BODY_CHARS = 2_048;

function methodNotAllowed(allow: string): Response {
  return errorResponse(405, "METHOD_NOT_ALLOWED", "Metode tidak diizinkan.", { Allow: allow });
}

/** POST /api/v1/admin/login  {token, identifier?} */
export async function handleLogin(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed("POST");
  const cfg = getAdminConfig(env);
  if (!cfg) {
    console.error("[config] ADMIN_TOKEN/SESSION_SECRET belum diatur atau terlalu pendek");
    return errorResponse(500, "INTERNAL_ERROR", "Terjadi kesalahan pada server.");
  }
  if (!originAllowed(request, env)) return forbiddenOrigin();
  if (!(request.headers.get("Content-Type") ?? "").toLowerCase().includes("application/json")) {
    return errorResponse(400, "INVALID_REQUEST", "Permintaan tidak valid.");
  }

  let token: string;
  let identifier = "admin";
  try {
    const text = await request.text();
    if (text.length > MAX_BODY_CHARS) return errorResponse(413, "PAYLOAD_TOO_LARGE", "Permintaan terlalu besar.");
    const body = JSON.parse(text) as Record<string, unknown>;
    if (typeof body.token !== "string" || body.token.length < 1 || body.token.length > 256) throw new Error("x");
    token = body.token;
    if (body.identifier !== undefined) {
      if (!isValidIdentifier(body.identifier)) throw new Error("x");
      identifier = body.identifier;
    }
  } catch {
    return errorResponse(400, "INVALID_REQUEST", "Permintaan tidak valid.");
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const keyHash = await ipKeyHash(cfg, clientIp(request));

  try {
    const retryAfter = await lockoutRemainingSec(env, keyHash, nowSec);
    if (retryAfter > 0) {
      return errorResponse(429, "TOO_MANY_ATTEMPTS", "Terlalu banyak percobaan. Coba lagi nanti.", {
        "Retry-After": String(retryAfter),
      });
    }

    const valid = await verifyAdminToken(cfg, token);
    await recordLoginAttempt(env, keyHash, valid, nowSec);
    if (!valid) return errorResponse(401, "UNAUTHORIZED", "Autentikasi gagal.");
  } catch {
    return errorResponse(503, "SERVICE_UNAVAILABLE", "Layanan sementara tidak tersedia.", { "Retry-After": "60" });
  }

  const { session, cookieValue } = await createSession(cfg, identifier, nowSec);
  return jsonResponse(
    {
      success: true,
      identifier: session.sub,
      csrf_token: session.csrf,
      expires_at: toWibIso(new Date(session.exp * 1000)),
      expires_at_epoch: session.exp,
    },
    200,
    { "Set-Cookie": buildSetCookie(cfg, cookieValue, SESSION_TTL_SEC) },
  );
}

/** POST /api/v1/admin/logout: menghapus cookie. (Sesi stateless: pencabutan total = ganti SESSION_SECRET.) */
export async function handleLogout(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed("POST");
  const cfg = getAdminConfig(env);
  if (!cfg) return errorResponse(500, "INTERNAL_ERROR", "Terjadi kesalahan pada server.");
  if (!originAllowed(request, env)) return forbiddenOrigin();
  return jsonResponse({ success: true }, 200, { "Set-Cookie": buildSetCookie(cfg, "", 0) });
}

/** GET /api/v1/admin/session: memeriksa sesi dan mengembalikan token CSRF untuk halaman yang dimuat ulang. */
export async function handleSession(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed("GET");
  const guard = await requireAdmin(request, env, { csrf: false });
  if (!guard.ok) return guard.response;
  const { session } = guard;
  return jsonResponse({
    success: true,
    authenticated: true,
    identifier: session.sub,
    csrf_token: session.csrf,
    expires_at: toWibIso(new Date(session.exp * 1000)),
    expires_at_epoch: session.exp,
  });
}

/** POST /api/v1/admin/nonce: nonce sekali pakai (60 detik) untuk aksi sensitif seperti pergantian darurat. */
export async function handleNonce(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") return methodNotAllowed("POST");
  const guard = await requireAdmin(request, env, { csrf: true });
  if (!guard.ok) return guard.response;
  try {
    const { nonce, expiresAt } = await issueNonce(env, guard.nowSec);
    return jsonResponse({ success: true, nonce, expires_at_epoch: expiresAt, valid_for_seconds: expiresAt - guard.nowSec });
  } catch {
    return errorResponse(503, "SERVICE_UNAVAILABLE", "Layanan sementara tidak tersedia.", { "Retry-After": "60" });
  }
}
