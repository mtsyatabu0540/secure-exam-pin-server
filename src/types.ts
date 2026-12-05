// Binding dan variabel lingkungan Worker.
// Rahasia (ADMIN_TOKEN, SESSION_SECRET) ditambahkan ke interface ini pada tahap yang memakainya.
export interface Env {
  DB: D1Database;
  /** Kunci AES-256 (32 byte, base64). Secret Cloudflare / .dev.vars. */
  PIN_ENC_KEY: string;
  /** API key yang dikirim aplikasi siswa (header X-App-Key). Secret Cloudflare / .dev.vars. */
  APP_API_KEY: string;
  /** Rate limiter (binding Workers Rate Limiting). */
  IP_LIMITER?: RateLimit;
  DEVICE_LIMITER?: RateLimit;
  AUTH_FAIL_LIMITER?: RateLimit;
  ALLOWED_ORIGIN?: string;
}
