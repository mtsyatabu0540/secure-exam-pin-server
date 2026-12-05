// Binding dan variabel lingkungan Worker.
// Rahasia (ADMIN_TOKEN, PIN_ENC_KEY, SESSION_SECRET, APP_API_KEY) ditambahkan
// ke interface ini pada tahap yang memakainya.
export interface Env {
  DB: D1Database;
  ALLOWED_ORIGIN?: string;
}
