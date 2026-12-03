import { errorResponse } from "./lib/response";
import { handleHealth } from "./routes/health";
import type { Env } from "./types";

export async function handleRequest(
  request: Request,
  _env: Env,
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

  return errorResponse(404, "NOT_FOUND", "Endpoint tidak ditemukan.");
}
