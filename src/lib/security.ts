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

// ---------- base64url, HMAC, hash ----------
export function bytesToBase64Url(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(value: string) {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const s = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

/** Token acak (CSPRNG), base64url. */
export function randomToken(byteLength = 16): string {
  return bytesToBase64Url(crypto.getRandomValues(new Uint8Array(byteLength)));
}

export async function sha256Hex(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function hmacKey(secret: string, usage: "sign" | "verify") {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, [
    usage,
  ]);
}

export async function hmacSign(secret: string, data: string): Promise<string> {
  const sig = await crypto.subtle.sign("HMAC", await hmacKey(secret, "sign"), new TextEncoder().encode(data));
  return bytesToBase64Url(new Uint8Array(sig));
}

/** Verifikasi HMAC (subtle.verify berjalan dalam waktu konstan). */
export async function hmacVerify(secret: string, data: string, signatureB64Url: string): Promise<boolean> {
  try {
    return await crypto.subtle.verify(
      "HMAC",
      await hmacKey(secret, "verify"),
      base64UrlToBytes(signatureB64Url),
      new TextEncoder().encode(data),
    );
  } catch {
    return false;
  }
}
