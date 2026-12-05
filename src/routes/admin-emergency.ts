import { requireAdmin } from "../middleware/admin-guard";
import { errorResponse, jsonResponse } from "../lib/response";
import { clientIp } from "../lib/security";
import { toWibIso } from "../lib/time";
import { consumeNonce, ipKeyHash, verifyAdminToken } from "../services/admin-auth";
import {
  emergencyLockoutRemainingSec,
  emergencyRotate,
  logEmergencyOutcome,
  MAX_REASON_LENGTH,
  recordEmergencyAttempt,
} from "../services/emergency-rotation";
import type { Env } from "../types";

const MAX_BODY_CHARS = 2_048;
const CONTROL_CHARS = /[\u0000-\u001F\u007F]/g;

const wib = (epochSec: number): string => toWibIso(new Date(epochSec * 1000));

/**
 * POST /api/v1/admin/emergency-rotate  {token, nonce, reason?}
 *
 * Lapisan perlindungan (urutan):
 *  1. sesi admin valid + header CSRF + origin (requireAdmin)
 *  2. kunci brute force scope 'emergency' (per IP, hash)
 *  3. nonce sekali pakai (dipakai atomik; tanpa nonce valid, token tidak pernah diperiksa)
 *  4. token administrator diketik ulang (waktu konstan)
 *  5. rotasi atomik + audit log dalam satu db.batch()
 */
export async function handleEmergencyRotate(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") {
    return errorResponse(405, "METHOD_NOT_ALLOWED", "Metode tidak diizinkan.", { Allow: "POST" });
  }
  const guard = await requireAdmin(request, env, { csrf: true });
  if (!guard.ok) return guard.response;
  const { session, cfg, nowSec } = guard;

  if (!(request.headers.get("Content-Type") ?? "").toLowerCase().includes("application/json")) {
    return errorResponse(400, "INVALID_REQUEST", "Permintaan tidak valid.");
  }

  let token: string;
  let nonce: string;
  let reason: string | null = null;
  try {
    const text = await request.text();
    if (text.length > MAX_BODY_CHARS) return errorResponse(413, "PAYLOAD_TOO_LARGE", "Permintaan terlalu besar.");
    const body = JSON.parse(text) as Record<string, unknown>;
    if (typeof body.token !== "string" || body.token.length < 1 || body.token.length > 256) throw new Error("x");
    if (typeof body.nonce !== "string" || body.nonce.length < 1 || body.nonce.length > 128) throw new Error("x");
    token = body.token;
    nonce = body.nonce;
    if (body.reason !== undefined && body.reason !== null) {
      if (typeof body.reason !== "string") throw new Error("x");
      const cleaned = body.reason.replace(CONTROL_CHARS, " ").trim();
      if (cleaned.length > MAX_REASON_LENGTH) throw new Error("x");
      reason = cleaned.length > 0 ? cleaned : null;
    }
  } catch {
    return errorResponse(400, "INVALID_REQUEST", "Permintaan tidak valid.");
  }

  const keyHash = await ipKeyHash(cfg, clientIp(request));

  try {
    const retryAfter = await emergencyLockoutRemainingSec(env, keyHash, nowSec);
    if (retryAfter > 0) {
      return errorResponse(429, "TOO_MANY_ATTEMPTS", "Terlalu banyak percobaan. Coba lagi nanti.", {
        "Retry-After": String(retryAfter),
      });
    }

    // Nonce dipakai lebih dulu: tanpa nonce valid, token tidak pernah diperiksa (tidak ada oracle tebak token).
    if (!(await consumeNonce(env, nonce, nowSec))) {
      return errorResponse(400, "NONCE_INVALID", "Kode konfirmasi tidak valid atau sudah kedaluwarsa. Coba lagi.");
    }

    const valid = await verifyAdminToken(cfg, token);
    await recordEmergencyAttempt(env, keyHash, valid, nowSec);
    if (!valid) {
      await logEmergencyOutcome(env, nowSec, session.sub, "skipped", "Ditolak: token administrator salah");
      // 403 (bukan 401) agar dashboard tidak mengira sesi berakhir.
      return errorResponse(403, "TOKEN_INVALID", "Token administrator salah.");
    }
  } catch {
    return errorResponse(503, "SERVICE_UNAVAILABLE", "Layanan sementara tidak tersedia.", { "Retry-After": "60" });
  }

  try {
    const result = await emergencyRotate(env, new Date(), session.sub, reason);
    if (!result.ok) {
      return errorResponse(
        409,
        "ROTATION_CONFLICT",
        "Ada pergantian PIN lain yang berlangsung bersamaan. Segarkan dashboard dan periksa PIN aktif.",
      );
    }
    return jsonResponse({
      success: true,
      rotation_type: "emergency",
      pin_version: result.pinVersion,
      sequence: result.sequence,
      issued_at: wib(result.issuedAt),
      expires_at: wib(result.expiresAt),
      issued_at_epoch: result.issuedAt,
      expires_at_epoch: result.expiresAt,
      rotated_by: session.sub,
    });
  } catch (err) {
    const code =
      err instanceof Error && err.message.startsWith("PIN_ENC_KEY") ? "CONFIG_ERROR" : "ROTATION_ERROR";
    await logEmergencyOutcome(env, nowSec, session.sub, "failed", `Pergantian darurat gagal (${code})`);
    console.error(`[emergency] gagal code=${code}`); // tanpa detail error, tanpa PIN
    if (code === "CONFIG_ERROR") return errorResponse(500, "INTERNAL_ERROR", "Terjadi kesalahan pada server.");
    return errorResponse(503, "SERVICE_UNAVAILABLE", "Layanan sementara tidak tersedia.", { "Retry-After": "60" });
  }
}
