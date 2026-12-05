// Binding dan variabel lingkungan Worker.
// Rahasia (ADMIN_TOKEN, SESSION_SECRET, APP_API_KEY) ditambahkan ke interface ini
// pada tahap yang memakainya.
export interface Env {
  DB: D1Database;
  /** Kunci AES-256 (32 byte, base64). Secret Cloudflare / .dev.vars. */
  PIN_ENC_KEY: string;
  ALLOWED_ORIGIN?: string;
}
