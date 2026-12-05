import { decryptPin } from "../lib/crypto";
import { errorResponse, jsonResponse } from "../lib/response";
import { TIMEZONE, toWibIso, wibDayStartSec } from "../lib/time";
import { requireAdmin } from "../middleware/admin-guard";
import type { Env } from "../types";

const DAY_SECONDS = 86_400;
const DEFAULT_HISTORY_LIMIT = 20;
const MAX_HISTORY_LIMIT = 100;

function methodNotAllowed(): Response {
  return errorResponse(405, "METHOD_NOT_ALLOWED", "Metode tidak diizinkan.", { Allow: "GET" });
}

const wib = (epochSec: number): string => toWibIso(new Date(epochSec * 1000));

interface ActiveRow {
  id: number;
  period_key: string;
  sequence: number;
  issued_at: number;
  expires_at: number;
  rotation_type: string;
}

/** GET /api/v1/admin/status — status server, PIN aktif (TANPA nilai PIN), pergantian berikutnya. */
export async function handleStatus(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed();
  const guard = await requireAdmin(request, env, { csrf: false });
  if (!guard.ok) return guard.response;
  const nowSec = guard.nowSec;

  let database: "ok" | "error" = "ok";
  let active: ActiveRow | null = null;
  let last: { created_at: number; rotation_type: string; admin_identifier: string | null } | null = null;
  let failures24h = 0;
  try {
    active = await env.DB.prepare(
      `SELECT id, period_key, sequence, issued_at, expires_at, rotation_type
         FROM pin_settings WHERE status = 'active' ORDER BY id DESC LIMIT 1`,
    ).first<ActiveRow>();
    last = await env.DB.prepare(
      `SELECT created_at, rotation_type, admin_identifier
         FROM pin_rotation_logs WHERE status = 'success' ORDER BY id DESC LIMIT 1`,
    ).first();
    const f = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM pin_rotation_logs WHERE status = 'failed' AND created_at > ?1",
    )
      .bind(nowSec - DAY_SECONDS)
      .first<{ n: number }>();
    failures24h = f?.n ?? 0;
  } catch {
    database = "error";
  }

  const nextAt = wibDayStartSec(new Date(nowSec * 1000)) + DAY_SECONDS;
  let pin: Record<string, unknown>;
  if (active && active.expires_at > nowSec) {
    pin = {
      state: "active",
      pin_version: active.id,
      period_key: active.period_key,
      rotation_type: active.rotation_type,
      issued_at: wib(active.issued_at),
      expires_at: wib(active.expires_at),
      expires_at_epoch: active.expires_at,
      seconds_remaining: active.expires_at - nowSec,
    };
  } else if (active) {
    pin = { state: "expired", pin_version: active.id, expires_at: wib(active.expires_at) };
  } else {
    pin = { state: "unavailable" };
  }

  return jsonResponse({
    success: true,
    server: { status: "ok", database, timezone: TIMEZONE },
    server_time: wib(nowSec),
    server_time_epoch: nowSec,
    pin,
    next_rotation: { at: wib(nextAt), at_epoch: nextAt, seconds_until: nextAt - nowSec },
    last_rotation: last
      ? { type: last.rotation_type, at: wib(last.created_at), admin_identifier: last.admin_identifier }
      : null,
    recent_failures_24h: failures24h,
  });
}

/**
 * GET /api/v1/admin/pin — PIN aktif dalam bentuk terbaca. HANYA untuk admin terautentikasi.
 * Nilai PIN tidak pernah di-log.
 */
export async function handleAdminPin(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed();
  const guard = await requireAdmin(request, env, { csrf: false });
  if (!guard.ok) return guard.response;

  let row: { id: number; period_key: string; sequence: number; pin_encrypted: string; expires_at: number } | null;
  try {
    row = await env.DB.prepare(
      `SELECT id, period_key, sequence, pin_encrypted, expires_at
         FROM pin_settings WHERE status = 'active' AND expires_at > ?1 LIMIT 1`,
    )
      .bind(guard.nowSec)
      .first();
  } catch {
    return errorResponse(503, "SERVICE_UNAVAILABLE", "Layanan sementara tidak tersedia.", { "Retry-After": "60" });
  }
  if (!row) return errorResponse(404, "PIN_UNAVAILABLE", "Belum ada PIN aktif.");

  try {
    const pin = await decryptPin(row.pin_encrypted, env.PIN_ENC_KEY, `${row.period_key}:${row.sequence}`);
    return jsonResponse({ success: true, pin, pin_version: row.id, expires_at: wib(row.expires_at) });
  } catch {
    return errorResponse(
      500,
      "PIN_UNREADABLE",
      "PIN tersimpan tidak dapat dibaca. Gunakan Ganti PIN Darurat untuk membuat PIN baru.",
    );
  }
}

/** GET /api/v1/admin/history?limit=20 — riwayat pergantian (tanpa PIN). */
export async function handleHistory(request: Request, env: Env): Promise<Response> {
  if (request.method !== "GET") return methodNotAllowed();
  const guard = await requireAdmin(request, env, { csrf: false });
  if (!guard.ok) return guard.response;

  let limit = DEFAULT_HISTORY_LIMIT;
  const raw = new URL(request.url).searchParams.get("limit");
  if (raw !== null) {
    if (!/^\d{1,3}$/.test(raw) || Number(raw) < 1) {
      return errorResponse(400, "INVALID_REQUEST", "Parameter limit tidak valid.");
    }
    limit = Math.min(Number(raw), MAX_HISTORY_LIMIT);
  }

  try {
    const { results } = await env.DB.prepare(
      `SELECT l.id, l.created_at, l.rotation_type, l.status, l.admin_identifier, l.description,
              l.pin_setting_id, s.period_key, s.issued_at, s.expires_at, s.status AS pin_status
         FROM pin_rotation_logs l
         LEFT JOIN pin_settings s ON s.id = l.pin_setting_id
        ORDER BY l.id DESC LIMIT ?1`,
    )
      .bind(limit)
      .all<{
        id: number;
        created_at: number;
        rotation_type: string;
        status: string;
        admin_identifier: string | null;
        description: string | null;
        pin_setting_id: number | null;
        period_key: string | null;
        issued_at: number | null;
        expires_at: number | null;
        pin_status: string | null;
      }>();

    return jsonResponse({
      success: true,
      items: results.map((r) => ({
        id: r.id,
        at: wib(r.created_at),
        type: r.rotation_type,
        status: r.status,
        admin_identifier: r.admin_identifier,
        description: r.description,
        pin_version: r.pin_setting_id,
        period_key: r.period_key,
        issued_at: r.issued_at === null ? null : wib(r.issued_at),
        expires_at: r.expires_at === null ? null : wib(r.expires_at),
        pin_status: r.pin_status,
      })),
    });
  } catch {
    return errorResponse(503, "SERVICE_UNAVAILABLE", "Layanan sementara tidak tersedia.", { "Retry-After": "60" });
  }
}
