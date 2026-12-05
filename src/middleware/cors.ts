import type { Env } from "../types";

/** CORS hanya untuk SATU origin yang cocok persis dengan ALLOWED_ORIGIN. Tanpa itu: tidak ada header CORS. */
export function corsHeaders(request: Request, env: Env): Record<string, string> | null {
  const origin = request.headers.get("Origin");
  if (!origin || !env.ALLOWED_ORIGIN || origin !== env.ALLOWED_ORIGIN) return null;
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, X-CSRF-Token",
    "Access-Control-Max-Age": "600",
    Vary: "Origin",
  };
}

export function withCors(request: Request, env: Env, response: Response): Response {
  const headers = corsHeaders(request, env);
  if (!headers) return response;
  const out = new Response(response.body, response);
  for (const [k, v] of Object.entries(headers)) out.headers.set(k, v);
  return out;
}
