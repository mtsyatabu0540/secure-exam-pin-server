// Binding dan variabel lingkungan Worker.
export interface Env {
  DB: D1Database;
  /** Kunci AES-256 (32 byte, base64). Secret Cloudflare / .dev.vars. */
  PIN_ENC_KEY: string;
  /** API key aplikasi siswa (header X-App-Key). Secret. */
  APP_API_KEY: string;
  /** API key lama; diterima sementara selama masa transisi rotasi. Secret, opsional. */
  APP_API_KEY_PREVIOUS?: string;
  /** Token administrator (minimal 32 karakter). Secret. */
  ADMIN_TOKEN: string;
  /** Kunci penandatangan sesi admin (minimal 32 karakter). Secret. */
  SESSION_SECRET: string;
  /** Hanya "development" untuk uji lokal lewat http; kosong = mode produksi (cookie Secure). */
  ENVIRONMENT?: string;
  /** Satu-satunya origin yang boleh memakai CORS ke endpoint admin. Kosong = tanpa CORS. */
  ALLOWED_ORIGIN?: string;
  /** Rate limiter (binding Workers Rate Limiting). */
  IP_LIMITER?: RateLimit;
  DEVICE_LIMITER?: RateLimit;
  AUTH_FAIL_LIMITER?: RateLimit;
  ADMIN_LIMITER?: RateLimit;
}
