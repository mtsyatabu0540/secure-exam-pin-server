import { errorResponse } from "./lib/response";
import { handleRequest } from "./router";
import type { Env } from "./types";

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    try {
      return await handleRequest(request, env, ctx);
    } catch {
      // Jangan bocorkan detail error, stack trace, atau data apa pun.
      return errorResponse(500, "INTERNAL_ERROR", "Terjadi kesalahan pada server.");
    }
  },
} satisfies ExportedHandler<Env>;
