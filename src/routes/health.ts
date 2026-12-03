import { jsonResponse } from "../lib/response";
import { TIMEZONE, toUtcIso, toWibIso } from "../lib/time";

// Health check publik. Tidak membaca database dan tidak mengandung data PIN.
export function handleHealth(): Response {
  const now = new Date();
  return jsonResponse({
    success: true,
    status: "ok",
    service: "secure-exam-pin-server",
    server_time: toWibIso(now),
    server_time_utc: toUtcIso(now),
    timezone: TIMEZONE,
  });
}
