import { errorResponse } from "../lib/response";
import { timingSafeEqualStrings } from "../lib/security";
import { getAdminConfig, readSession, type AdminConfig, type Session } from "../services/admin-auth";
import type { Env } from "../types";

export type GuardResult =
  | { ok: true; session: Session; cfg: AdminConfig; nowSec: number }
  | { ok: false; response: Response };

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** Origin yang diharapkan: ALLOWED_ORIGIN bila diatur, jika tidak origin permintaan itu sendiri. */
export function expectedOrigin(request: Request, env: Env): string {
  return env.ALLOWED_ORIGIN || new URL(request.url).origin;
}

/** Permintaan pengubah state dari browser harus berasal dari origin yang diizinkan. */
export function originAllowed(request: Request, env: Env): boolean {
  if (SAFE_METHODS.has(request.method)) return true;
  const origin = request.headers.get("Origin");
  if (origin === null) return true; // klien non-browser; tetap wajib cookie sesi + CSRF
  return origin === expectedOrigin(request, env);
}

export function forbiddenOrigin(): Response {
  return errorResponse(403, "FORBIDDEN_ORIGIN", "Permintaan ditolak.");
}

/** Wajib sesi admin valid; untuk metode pengubah state wajib pula token CSRF. */
export async function requireAdmin(request: Request, env: Env, opts: { csrf: boolean }): Promise<GuardResult> {
  const cfg = getAdminConfig(env);
  if (!cfg) {
    console.error("[config] ADMIN_TOKEN/SESSION_SECRET belum diatur atau terlalu pendek");
    return { ok: false, response: errorResponse(500, "INTERNAL_ERROR", "Terjadi kesalahan pada server.") };
  }
  if (!originAllowed(request, env)) return { ok: false, response: forbiddenOrigin() };

  const nowSec = Math.floor(Date.now() / 1000);
  const session = await readSession(cfg, request, nowSec);
  if (!session) return { ok: false, response: errorResponse(401, "UNAUTHORIZED", "Autentikasi diperlukan.") };

  if (opts.csrf) {
    const header = request.headers.get("X-CSRF-Token") ?? "";
    if (!(await timingSafeEqualStrings(header, session.csrf))) {
      return { ok: false, response: errorResponse(403, "CSRF_INVALID", "Permintaan ditolak.") };
    }
  }
  return { ok: true, session, cfg, nowSec };
}
