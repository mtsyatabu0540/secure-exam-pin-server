import { errorResponse } from "./lib/response";
import { allowedByLimiter, clientIp } from "./lib/security";
import { corsHeaders, withCors } from "./middleware/cors";
import { handleHealth } from "./routes/health";
import { handleLogin, handleLogout, handleNonce, handleSession } from "./routes/admin-auth";
import { handlePinCurrent } from "./routes/pin-current";
import type { Env } from "./types";

async function handleAdmin(request: Request, env: Env, path: string): Promise<Response> {
  // Preflight CORS: hanya untuk origin yang cocok persis dengan ALLOWED_ORIGIN
  if (request.method === "OPTIONS") {
    const headers = corsHeaders(request, env);
    return headers
      ? new Response(null, { status: 204, headers })
      : errorResponse(403, "FORBIDDEN_ORIGIN", "Permintaan ditolak.");
  }

  // Batas laju per IP untuk seluruh endpoint admin (sebelum menyentuh database)
  if (!(await allowedByLimiter(env.ADMIN_LIMITER, clientIp(request)))) {
    return errorResponse(429, "RATE_LIMITED", "Terlalu banyak permintaan. Coba lagi nanti.", { "Retry-After": "60" });
  }

  switch (path) {
    case "/api/v1/admin/login":
      return handleLogin(request, env);
    case "/api/v1/admin/logout":
      return handleLogout(request, env);
    case "/api/v1/admin/session":
      return handleSession(request, env);
    case "/api/v1/admin/nonce":
      return handleNonce(request, env);
    default:
      return errorResponse(404, "NOT_FOUND", "Endpoint tidak ditemukan.");
  }
}

export async function handleRequest(
  request: Request,
  env: Env,
  _ctx: ExecutionContext,
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";

  if (path === "/api/v1/health") {
    if (request.method !== "GET") {
      return errorResponse(405, "METHOD_NOT_ALLOWED", "Metode tidak diizinkan.", {
        Allow: "GET",
      });
    }
    return handleHealth();
  }

  // Endpoint aplikasi siswa: aplikasi native, tidak pernah diberi header CORS.
  if (path === "/api/v1/pin/current") {
    return handlePinCurrent(request, env);
  }

  if (path.startsWith("/api/v1/admin/")) {
    return withCors(request, env, await handleAdmin(request, env, path));
  }

  return errorResponse(404, "NOT_FOUND", "Endpoint tidak ditemukan.");
}
