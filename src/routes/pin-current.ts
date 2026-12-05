import { errorResponse, jsonResponse } from "../lib/response";
import { allowedByLimiter, clientIp, isValidDeviceId, timingSafeEqualStrings } from "../lib/security";
import { TIMEZONE, toWibIso } from "../lib/time";
import type { Env } from "../types";

interface ActivePinRow {
  id: number;
  pin_hash: string;
  salt: string;
  iterations: number;
  issued_at: number;
  expires_at: number;
}

const RETRY_AFTER = { "Retry-After": "60" };

/**
 * GET /api/v1/pin/current  (aplikasi siswa)
 * Hanya MEMBACA PIN aktif; tidak pernah membuat PIN. PIN polos tidak dikirim dan tidak
 * pernah di-log: aplikasi menerima verifier PBKDF2 untuk memeriksa input pengguna secara offline.
 * Urutan pemeriksaan sengaja menaruh pemeriksaan murah (tanpa database) lebih dulu.
 */
export async function handlePinCurrent(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") {
    return errorResponse(405, "METHOD_NOT_ALLOWED", "Metode tidak diizinkan.", { Allow: "GET" });
  }
  if (!env.APP_API_KEY) {
    console.error("[config] APP_API_KEY belum diatur");
    return errorResponse(500, "INTERNAL_ERROR", "Terjadi kesalahan pada server.");
  }

  const ip = clientIp(request);

  // 1) Batas per IP (longgar: banyak siswa bisa berbagi satu IP sekolah)
  if (!(await allowedByLimiter(env.IP_LIMITER, ip))) {
    return errorResponse(429, "RATE_LIMITED", "Terlalu banyak permintaan. Coba lagi nanti.", RETRY_AFTER);
  }

  // 2) API key aplikasi (waktu konstan); kegagalan dibatasi lebih ketat
  const appKey = request.headers.get("X-App-Key") ?? "";
  // Kunci saat ini dan (selama transisi rotasi) kunci sebelumnya; keduanya selalu dihitung.
  const matchesCurrent = await timingSafeEqualStrings(appKey, env.APP_API_KEY);
  const matchesPrevious = env.APP_API_KEY_PREVIOUS
    ? await timingSafeEqualStrings(appKey, env.APP_API_KEY_PREVIOUS)
    : false;
  if (!matchesCurrent && !matchesPrevious) {
    if (!(await allowedByLimiter(env.AUTH_FAIL_LIMITER, ip))) {
      return errorResponse(429, "RATE_LIMITED", "Terlalu banyak permintaan. Coba lagi nanti.", RETRY_AFTER);
    }
    return errorResponse(401, "UNAUTHORIZED", "Autentikasi gagal.");
  }

  // 3) Device ID (acak per instalasi)
  const deviceId = request.headers.get("X-Device-Id");
  if (!isValidDeviceId(deviceId)) {
    return errorResponse(400, "INVALID_DEVICE_ID", "Header X-Device-Id tidak valid.");
  }

  // 4) Batas per perangkat
  if (!(await allowedByLimiter(env.DEVICE_LIMITER, deviceId))) {
    return errorResponse(429, "RATE_LIMITED", "Terlalu banyak permintaan. Coba lagi nanti.", RETRY_AFTER);
  }

  // 5) Baca PIN aktif. PIN yang sudah lewat expires_at TIDAK PERNAH disajikan,
  //    walaupun statusnya masih 'active' (mis. cron gagal).
  const now = new Date();
  const nowSec = Math.floor(now.getTime() / 1000);
  let row: ActivePinRow | null;
  try {
    row = await env.DB.prepare(
      `SELECT id, pin_hash, salt, iterations, issued_at, expires_at
         FROM pin_settings
        WHERE status = 'active' AND issued_at <= ?1 AND expires_at > ?1
        LIMIT 1`,
    )
      .bind(nowSec)
      .first<ActivePinRow>();
  } catch {
    return errorResponse(503, "SERVICE_UNAVAILABLE", "Layanan sementara tidak tersedia.", RETRY_AFTER);
  }

  if (!row) {
    return errorResponse(503, "PIN_UNAVAILABLE", "PIN belum tersedia untuk periode ini.", RETRY_AFTER);
  }

  return jsonResponse({
    success: true,
    pin_version: row.id,
    verifier: {
      algorithm: "PBKDF2-HMAC-SHA256",
      salt: row.salt,
      iterations: row.iterations,
      hash: row.pin_hash,
      key_length_bytes: 32,
      encoding: "base64",
    },
    issued_at: toWibIso(new Date(row.issued_at * 1000)),
    expires_at: toWibIso(new Date(row.expires_at * 1000)),
    issued_at_epoch: row.issued_at,
    expires_at_epoch: row.expires_at,
    server_time: toWibIso(now),
    server_time_epoch: nowSec,
    valid_for_seconds: row.expires_at - nowSec,
    timezone: TIMEZONE,
  });
}
