// Utilitas keamanan umum.

/** Perbandingan string dalam waktu konstan (membandingkan digest SHA-256 keduanya). */
export async function timingSafeEqualStrings(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const x = new Uint8Array(da);
  const y = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i]! ^ y[i]!;
  return diff === 0;
}

/** IP klien dari header yang diisi Cloudflare. */
export function clientIp(request: Request): string {
  return request.headers.get("cf-connecting-ip") ?? "unknown";
}

/** Device ID: 16-64 karakter [A-Za-z0-9_-] (UUID acak per instalasi memenuhi syarat). */
export function isValidDeviceId(value: string | null): value is string {
  return value !== null && /^[A-Za-z0-9_-]{16,64}$/.test(value);
}

/**
 * Rate limiter gagal-terbuka: jika binding bermasalah, permintaan sah tetap dilayani
 * (PIN keluar tidak boleh terkunci karena gangguan limiter).
 */
export async function allowedByLimiter(limiter: RateLimit | undefined, key: string): Promise<boolean> {
  if (!limiter) return true;
  try {
    const { success } = await limiter.limit({ key });
    return success;
  } catch {
    return true;
  }
}
