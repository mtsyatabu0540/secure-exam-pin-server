import { buildPinRecord, generatePin } from "../lib/crypto";
import { wibDateKey, wibDayStartSec } from "../lib/time";
import { LOCK_MAX_FAILURES, LOCK_WINDOW_SEC } from "./admin-auth";
import type { Env } from "../types";

const DAY_SECONDS = 86_400;

/** Panjang maksimal alasan yang boleh diisi admin (tercatat di riwayat). */
export const MAX_REASON_LENGTH = 200;

export type EmergencyResult =
  | { ok: true; pinVersion: number; sequence: number; issuedAt: number; expiresAt: number }
  | { ok: false; reason: "CONFLICT" };

// ---------- anti brute force khusus pergantian darurat (scope 'emergency', per IP, hash) ----------

/** Detik tersisa sampai boleh mencoba lagi; 0 bila tidak terkunci. */
export async function emergencyLockoutRemainingSec(env: Env, keyHash: string, nowSec: number): Promise<number> {
  const { results } = await env.DB.prepare(
    `SELECT attempted_at FROM auth_attempts
      WHERE scope = 'emergency' AND key_hash = ?1 AND success = 0 AND attempted_at > ?2
      ORDER BY attempted_at DESC LIMIT ?3`,
  )
    .bind(keyHash, nowSec - LOCK_WINDOW_SEC, LOCK_MAX_FAILURES)
    .all<{ attempted_at: number }>();
  if (results.length < LOCK_MAX_FAILURES) return 0;
  const oldestInWindow = results[LOCK_MAX_FAILURES - 1]!.attempted_at;
  return Math.max(oldestInWindow + LOCK_WINDOW_SEC - nowSec, 1);
}

export async function recordEmergencyAttempt(env: Env, keyHash: string, success: boolean, nowSec: number): Promise<void> {
  await env.DB.prepare(
    "INSERT INTO auth_attempts (scope, key_hash, attempted_at, success) VALUES ('emergency', ?1, ?2, ?3)",
  )
    .bind(keyHash, nowSec, success ? 1 : 0)
    .run();
}

/** Catatan audit untuk percobaan yang ditolak atau gagal. Tanpa PIN. Kegagalan mencatat diabaikan. */
export async function logEmergencyOutcome(
  env: Env,
  nowSec: number,
  adminIdentifier: string,
  status: "failed" | "skipped",
  description: string,
): Promise<void> {
  try {
    await env.DB.prepare(
      `INSERT INTO pin_rotation_logs (rotation_type, created_at, admin_identifier, status, description)
       VALUES ('emergency', ?1, ?2, ?3, ?4)`,
    )
      .bind(nowSec, adminIdentifier, status, description)
      .run();
  } catch {
    // Database tidak tersedia: tidak ada yang bisa dicatat.
  }
}

/**
 * Pergantian PIN darurat. PIN baru berlaku seketika sampai 00.00 WIB berikutnya, sehingga
 * pergantian harian otomatis tetap berjalan normal.
 *
 * Atomik (satu db.batch): PIN aktif lama -> superseded, PIN baru disisipkan, log audit ditulis.
 * Setiap statement dijaga "sequence tertinggi pada period_key ini masih sama dengan yang dibaca".
 * Jika ada pergantian lain yang menyela, tidak ada yang berubah dan hasilnya CONFLICT.
 *
 * PIN tidak pernah di-log dan tidak dikembalikan; admin melihatnya lewat GET /api/v1/admin/pin.
 */
export async function emergencyRotate(
  env: Env,
  now: Date,
  adminIdentifier: string,
  reason: string | null,
): Promise<EmergencyResult> {
  const nowSec = Math.floor(now.getTime() / 1000);
  const periodKey = wibDateKey(now);
  const expiresAt = wibDayStartSec(now) + DAY_SECONDS; // 00.00 WIB berikutnya

  const maxRow = await env.DB.prepare(
    "SELECT COALESCE(MAX(sequence), -1) AS m FROM pin_settings WHERE period_key = ?1",
  )
    .bind(periodKey)
    .first<{ m: number }>();
  const observedMax = maxRow?.m ?? -1;
  const sequence = Math.max(observedMax, 0) + 1; // darurat selalu sequence >= 1

  const pin = generatePin();
  const rec = await buildPinRecord(pin, env.PIN_ENC_KEY, `${periodKey}:${sequence}`);
  const description = reason ? `Pergantian darurat: ${reason}` : "Pergantian darurat";

  const guard = "(SELECT COALESCE(MAX(sequence), -1) FROM pin_settings WHERE period_key = ?1) = ?2";
  const results = await env.DB.batch([
    // 1) PIN aktif yang ada -> superseded
    env.DB.prepare(
      `UPDATE pin_settings SET status = 'superseded', superseded_at = ?3
        WHERE status = 'active' AND ${guard}`,
    ).bind(periodKey, observedMax, nowSec),
    // 2) PIN darurat baru
    env.DB.prepare(
      `INSERT INTO pin_settings
         (period_key, sequence, pin_encrypted, pin_hash, salt, iterations,
          issued_at, expires_at, rotation_type, status)
       SELECT ?1, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'emergency', 'active'
        WHERE ${guard}`,
    ).bind(periodKey, observedMax, sequence, rec.pin_encrypted, rec.pin_hash, rec.salt, rec.iterations, nowSec, expiresAt),
    // 3) Audit log (hanya bila baris dari langkah 2 benar-benar milik pergantian ini)
    env.DB.prepare(
      `INSERT INTO pin_rotation_logs (rotation_type, created_at, admin_identifier, status, description, pin_setting_id)
       SELECT 'emergency', ?3, ?4, 'success', ?5, id
         FROM pin_settings
        WHERE period_key = ?1 AND sequence = ?2 AND pin_encrypted = ?6`,
    ).bind(periodKey, sequence, nowSec, adminIdentifier, description, rec.pin_encrypted),
  ]);

  const inserted = results[1];
  if (!inserted || inserted.meta.changes !== 1) return { ok: false, reason: "CONFLICT" };

  return {
    ok: true,
    pinVersion: inserted.meta.last_row_id,
    sequence,
    issuedAt: nowSec,
    expiresAt,
  };
}
