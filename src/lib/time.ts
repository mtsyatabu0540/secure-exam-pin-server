// Zona waktu proyek: Asia/Jakarta (WIB, UTC+7, tanpa DST).
export const TIMEZONE = "Asia/Jakarta";
const WIB_OFFSET_MS = 7 * 60 * 60 * 1000;

/** Format ISO 8601 dalam WIB, contoh: 2026-12-03T07:00:00+07:00 */
export function toWibIso(date: Date): string {
  const shifted = new Date(date.getTime() + WIB_OFFSET_MS);
  return shifted
    .toISOString()
    .replace(/\.\d{3}Z$/, "+07:00");
}

/** Format ISO 8601 UTC tanpa milidetik. */
export function toUtcIso(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}
