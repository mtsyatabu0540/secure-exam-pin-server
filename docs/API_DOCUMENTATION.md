# API_DOCUMENTATION

Semua respons berformat JSON, memakai HTTPS, dan membawa `Cache-Control: no-store`.
Error selalu berbentuk `{"success": false, "error": {"code": "...", "message": "..."}}`
tanpa stack trace dan tanpa PIN.

## GET /api/v1/health
Publik. Tidak membaca database dan tidak memuat PIN.

## GET /api/v1/pin/current
Dipakai aplikasi Secure Exam Browser. Hanya **membaca** PIN aktif; tidak pernah membuat PIN.
Cara aplikasi memakainya (validasi respons, cache offline, jam perangkat, error): INTEGRATION_GUIDE.md.

### Permintaan
| Header | Wajib | Keterangan |
|---|---|---|
| `X-App-Key` | ya | API key aplikasi (secret `APP_API_KEY`) |
| `X-Device-Id` | ya | ID acak per instalasi, 16-64 karakter `[A-Za-z0-9_-]` (UUID acak memenuhi syarat) |

### Respons 200
```json
{
  "success": true,
  "pin_version": 12,
  "verifier": {
    "algorithm": "PBKDF2-HMAC-SHA256",
    "salt": "<base64>",
    "iterations": 100000,
    "hash": "<base64>",
    "key_length_bytes": 32,
    "encoding": "base64"
  },
  "issued_at": "2026-12-05T00:00:00+07:00",
  "expires_at": "2026-12-06T00:00:00+07:00",
  "issued_at_epoch": 1764867600,
  "expires_at_epoch": 1764954000,
  "server_time": "2026-12-05T09:30:12+07:00",
  "server_time_epoch": 1764901812,
  "valid_for_seconds": 52188,
  "timezone": "Asia/Jakarta"
}
```
Nilai di atas hanya contoh format. **PIN polos tidak dikirim.** Aplikasi memeriksa PIN yang diketik
pengguna dengan menghitung `PBKDF2-HMAC-SHA256(PIN UTF-8, salt (base64-decode), iterations, 32 byte)`,
meng-encode base64, lalu membandingkannya dengan `hash` secara waktu-konstan.
Semua perangkat menerima verifier yang sama. Test vector ada di INTEGRATION_GUIDE.md bagian 3.

Catatan untuk aplikasi Android: `SecretKeyFactory "PBKDF2WithHmacSHA256"` baru tersedia mulai API 26.
Untuk semua API (23+) gunakan implementasi PBKDF2 di atas `Mac "HmacSHA256"` yang diberikan di INTEGRATION_GUIDE.md.

### Kode error
| HTTP | code | Arti | Tindakan aplikasi |
|---|---|---|---|
| 400 | INVALID_DEVICE_ID | `X-Device-Id` tidak valid | perbaiki, jangan ulangi tanpa perubahan |
| 401 | UNAUTHORIZED | API key salah/tidak ada | berhenti; jangan mencoba berulang |
| 405 | METHOD_NOT_ALLOWED | bukan GET | - |
| 429 | RATE_LIMITED | terlalu banyak permintaan | tunggu `Retry-After` (60 detik) |
| 503 | PIN_UNAVAILABLE | belum ada PIN aktif untuk periode ini | coba lagi nanti; pakai PIN lokal bila masih berlaku |
| 503 | SERVICE_UNAVAILABLE | gangguan database | coba lagi nanti; pakai PIN lokal bila masih berlaku |
| 500 | INTERNAL_ERROR | kesalahan server/konfigurasi | coba lagi nanti |

### Aturan server
- PIN yang `expires_at`-nya sudah lewat tidak pernah disajikan, walaupun status di database masih `active`.
- Urutan pemeriksaan: batas per IP, API key (waktu konstan), format device ID, batas per perangkat, baru membaca database.
  Permintaan tanpa kunci tidak menyentuh database.
- Rate limit: per IP 300/menit (longgar karena satu IP sekolah dipakai banyak siswa), per perangkat 10/menit,
  kegagalan API key per IP 5/menit. Binding rate limit Workers bersifat perkiraan dan terpisah di tiap lokasi
  Cloudflare; ia untuk meredam penyalahgunaan, bukan batas ketat.
- Jika binding rate limit bermasalah, permintaan tetap dilayani (gagal terbuka) agar PIN keluar tidak terkunci.
- Tidak ada header CORS: endpoint ini untuk aplikasi native, bukan browser.
- Setelah pergantian darurat, `pin_version` naik dan `issued_at_epoch` menjadi waktu pergantian; `expires_at_epoch` tetap 00.00 WIB berikutnya.

### Keterbatasan (dicatat juga di SECURITY.md)
API key yang tertanam di aplikasi dapat diekstrak oleh pihak yang membongkar APK. Pihak tersebut dapat
memanggil endpoint ini dan menerima verifier, lalu menebak PIN secara offline (hanya 1.000.000 kemungkinan).
Pembatasan laju dan pencatatan pelanggaran di aplikasi hanya mengurangi, tidak menghilangkan, risiko ini.

## Endpoint admin (`/api/v1/admin/*`)
Semua endpoint admin dibatasi laju per IP. Sesi memakai cookie `__Host-admin_session`
(`HttpOnly; Secure; SameSite=Strict`). Metode pengubah state (POST) wajib header `X-CSRF-Token`
(dari respons login atau `GET /session`) dan, bila browser mengirim `Origin`, origin harus cocok.

### POST /api/v1/admin/login
Body JSON (maks 2 KB): `{"token": "<ADMIN_TOKEN>", "identifier": "Pak Budi"}` (`identifier` opsional,
1-32 karakter `[A-Za-z0-9 ._-]`, dipakai untuk audit).
- 200: `{success, identifier, csrf_token, expires_at, expires_at_epoch}` + `Set-Cookie`
- 400 INVALID_REQUEST, 401 UNAUTHORIZED (generik), 403 FORBIDDEN_ORIGIN,
  413 PAYLOAD_TOO_LARGE, 429 TOO_MANY_ATTEMPTS (`Retry-After`), 503 SERVICE_UNAVAILABLE
- 500 bila `ADMIN_TOKEN`/`SESSION_SECRET` belum diatur atau kurang dari 32 karakter.

### GET /api/v1/admin/session
Memeriksa sesi. 200: `{success, authenticated, identifier, csrf_token, expires_at, expires_at_epoch}`; 401 bila tidak ada sesi.

### POST /api/v1/admin/logout
Menghapus cookie sesi. 200: `{success: true}`.

### POST /api/v1/admin/nonce
Wajib sesi + `X-CSRF-Token`. 200: `{success, nonce, expires_at_epoch, valid_for_seconds: 60}`.
Nonce hanya berlaku sekali dan dipakai oleh pergantian darurat.

### POST /api/v1/admin/emergency-rotate
Membuat PIN baru seketika dan menonaktifkan PIN aktif; PIN baru berlaku sampai 00.00 WIB berikutnya.
Wajib sesi + `X-CSRF-Token`. Body JSON (maks 2 KB): `{"token": "<ADMIN_TOKEN diketik ulang>", "nonce": "<dari /nonce>", "reason": "opsional, maks 200 karakter"}`.
- 200: `{success, rotation_type: "emergency", pin_version, sequence, issued_at, expires_at, issued_at_epoch, expires_at_epoch, rotated_by}`. PIN **tidak** dikembalikan; lihat lewat `GET /admin/pin`.
- 400 INVALID_REQUEST / NONCE_INVALID, 401 UNAUTHORIZED (sesi), 403 CSRF_INVALID / FORBIDDEN_ORIGIN / TOKEN_INVALID (token salah; sengaja bukan 401),
  405, 409 ROTATION_CONFLICT (ada pergantian lain bersamaan, tidak ada yang berubah), 413, 429 TOO_MANY_ATTEMPTS / RATE_LIMITED, 500 INTERNAL_ERROR, 503 SERVICE_UNAVAILABLE.
- Terkunci 15 menit setelah 8 token salah per IP (terpisah dari kunci login). Rincian alur, atomisitas, dan operasional: EMERGENCY_ROTATION.md.

### GET /api/v1/admin/status
Wajib sesi. Status server dan PIN aktif **tanpa nilai PIN**.
```json
{
  "success": true,
  "server": {"status": "ok", "database": "ok", "timezone": "Asia/Jakarta"},
  "server_time": "2026-12-06T09:30:00+07:00",
  "server_time_epoch": 1765000000,
  "pin": {"state": "active", "pin_version": 12, "period_key": "2026-12-06", "rotation_type": "auto",
          "issued_at": "...", "expires_at": "...", "expires_at_epoch": 0, "seconds_remaining": 52200},
  "next_rotation": {"at": "2026-12-07T00:00:00+07:00", "at_epoch": 0, "seconds_until": 52200},
  "last_rotation": {"type": "auto", "at": "...", "admin_identifier": null},
  "recent_failures_24h": 0
}
```
`pin.state`: `active`, `expired` (status aktif tetapi sudah lewat `expires_at`; tidak disajikan ke aplikasi), atau `unavailable`.
Bila database tidak dapat dijangkau: tetap 200 dengan `server.database = "error"`.

### GET /api/v1/admin/pin
Wajib sesi. Mengembalikan PIN aktif terbaca: `{success, pin, pin_version, expires_at}`.
404 `PIN_UNAVAILABLE` bila tidak ada PIN aktif; 500 `PIN_UNREADABLE` bila PIN tersimpan tidak bisa didekripsi
(mis. `PIN_ENC_KEY` berubah); 503 bila database tidak tersedia. Nilai PIN tidak pernah di-log.

### GET /api/v1/admin/history?limit=20
Wajib sesi. `limit` 1-100 (default 20), selain itu 400. Item terbaru lebih dulu, **tanpa PIN**:
`{id, at, type, status, admin_identifier, description, pin_version, period_key, issued_at, expires_at, pin_status}`.
`type`: `auto` atau `emergency`; `status`: `success`, `failed`, atau `skipped` (mis. token darurat salah).

### Dashboard
Halaman `/admin/` (dilayani Workers Static Assets). `/` dialihkan ke `/admin/`. Tidak ada token di JavaScript;
CSP `default-src 'none'; script-src 'self'; ...` melarang skrip dan gaya inline.

### CORS
Tanpa `ALLOWED_ORIGIN`, tidak ada header CORS. Bila diatur, hanya origin yang sama persis yang menerima
`Access-Control-Allow-*`; preflight dari origin lain dijawab 403. Dashboard yang disajikan Worker yang sama
tidak memerlukan CORS.
