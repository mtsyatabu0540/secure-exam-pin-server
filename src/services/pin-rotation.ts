import { buildPinRecord, generatePin } from "../lib/crypto";
import { wibDateKey, wibDayStartSec } from "../lib/time";
import type { Env } from "../types";

const DAY_SECONDS = 86_400;
const FAILURE_LOG_COOLDOWN_SEC = 3_600; // maks. 1 log gagal per jam agar tidak membanjiri
const ATTEMPT_RETENTION_SEC = 7 * DAY_SECONDS;

export type EnsureOutcome = "created" | "exists";

/**
 * Pastikan PIN otomatis untuk tanggal WIB saat ini ada. Idempoten dan aman terhadap
 * cron ganda: semua perubahan dilakukan dalam satu db.batch() (atomik) dan setiap
 * statement dijaga NOT EXISTS pada period_key yang sama.
 *
 * PIN tidak pernah masuk log. Pesan error dibuat generik.
 */
export async function ensureDailyPin(env: Env, now: Date): Promise<EnsureOutcome> {
  const nowSec = Math.floor(now.getTime() / 1000);
  const periodKey = wibDateKey(now);

  try {
    // Sudah ada baris untuk tanggal ini (otomatis atau darurat)? Tidak ada yang perlu dilakukan.
    const existing = await env.DB.prepare("SELECT id FROM pin_settings WHERE period_key = ?1 LIMIT 1")
      .bind(periodKey)
      .first<{ id: number }>();
    if (existing) return "exists";

    const issuedAt = wibDayStartSec(now); // 00.00 WIB tanggal ini
    const expiresAt = issuedAt + DAY_SECONDS; // 00.00 WIB berikutnya

    const pin = generatePin();
    const rec = await buildPinRecord(pin, env.PIN_ENC_KEY, `${periodKey}:0`);

    const results = await env.DB.batch([
      // 1) PIN aktif yang sudah lewat masa berlakunya -> expired
      env.DB.prepare(
        `UPDATE pin_settings SET status = 'expired'
         WHERE status = 'active' AND expires_at <= ?2
           AND NOT EXISTS (SELECT 1 FROM pin_settings WHERE period_key = ?1)`,
      ).bind(periodKey, nowSec),
      // 2) Sisa PIN aktif lain (anomali) -> superseded, supaya indeks "satu aktif" tidak tabrakan
      env.DB.prepare(
        `UPDATE pin_settings SET status = 'superseded', superseded_at = ?2
         WHERE status = 'active'
           AND NOT EXISTS (SELECT 1 FROM pin_settings WHERE period_key = ?1)`,
      ).bind(periodKey, nowSec),
      // 3) PIN baru
      env.DB.prepare(
        `INSERT INTO pin_settings
           (period_key, sequence, pin_encrypted, pin_hash, salt, iterations,
            issued_at, expires_at, rotation_type, status)
         SELECT ?1, 0, ?2, ?3, ?4, ?5, ?6, ?7, 'auto', 'active'
         WHERE NOT EXISTS (SELECT 1 FROM pin_settings WHERE period_key = ?1)`,
      ).bind(periodKey, rec.pin_encrypted, rec.pin_hash, rec.salt, rec.iterations, issuedAt, expiresAt),
    ]);

    // Kalah balapan dengan proses lain: statement 3 tidak menyisipkan apa pun.
    if (results[2]?.meta.changes !== 1) return "exists";

    await env.DB.prepare(
      `INSERT INTO pin_rotation_logs (rotation_type, created_at, status, description, pin_setting_id)
       VALUES ('auto', ?2, 'success', 'Pergantian otomatis harian',
               (SELECT id FROM pin_settings WHERE period_key = ?1 AND sequence = 0))`,
    )
      .bind(periodKey, nowSec)
      .run();

    return "created";
  } catch (err) {
    const code =
      err instanceof Error && err.message.startsWith("PIN_ENC_KEY") ? "CONFIG_ERROR" : "ROTATION_ERROR";
    await logFailure(env, nowSec, code);
    console.error(`[rotation] gagal code=${code}`); // tanpa detail error, tanpa PIN
    throw new Error(code);
  }
}

async function logFailure(env: Env, nowSec: number, code: string): Promise<void> {
  try {
    await env.DB.prepare(
      `INSERT INTO pin_rotation_logs (rotation_type, created_at, status, description)
       SELECT 'auto', ?3, 'failed', ?1
       WHERE NOT EXISTS (
         SELECT 1 FROM pin_rotation_logs
         WHERE status = 'failed' AND rotation_type = 'auto' AND created_at > ?2)`,
    )
      .bind(code, nowSec - FAILURE_LOG_COOLDOWN_SEC, nowSec)
      .run();
  } catch {
    // Database tidak tersedia: tidak ada yang bisa dicatat.
  }
}

/** Tandai PIN kedaluwarsa dan bersihkan data sementara. Kegagalan di sini tidak boleh menghentikan rotasi. */
export async function housekeeping(env: Env, now: Date): Promise<void> {
  const nowSec = Math.floor(now.getTime() / 1000);
  await env.DB.batch([
    env.DB.prepare("UPDATE pin_settings SET status = 'expired' WHERE status = 'active' AND expires_at <= ?1").bind(
      nowSec,
    ),
    env.DB.prepare("DELETE FROM admin_nonces WHERE expires_at < ?1").bind(nowSec),
    env.DB.prepare("DELETE FROM auth_attempts WHERE attempted_at < ?1").bind(nowSec - ATTEMPT_RETENTION_SEC),
  ]);
}

/** Dipanggil oleh Cron Trigger. Melempar error bila rotasi gagal agar run ditandai gagal di Cloudflare. */
export async function runScheduled(env: Env, now: Date): Promise<void> {
  let rotationError: unknown = null;
  try {
    await ensureDailyPin(env, now);
  } catch (err) {
    rotationError = err;
  }
  try {
    await housekeeping(env, now);
  } catch {
    console.error("[housekeeping] gagal");
  }
  if (rotationError) throw rotationError;
}
