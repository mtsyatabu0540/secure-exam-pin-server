# API_DOCUMENTATION

Semua respons berformat JSON, memakai HTTPS, dan membawa `Cache-Control: no-store`.
Error selalu berbentuk `{"success": false, "error": {"code": "...", "message": "..."}}`
tanpa stack trace dan tanpa PIN.

## GET /api/v1/health
Publik. Tidak membaca database dan tidak memuat PIN.

## GET /api/v1/pin/current
Dipakai aplikasi Secure Exam Browser. Hanya **membaca** PIN aktif; tidak pernah membuat PIN.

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
Semua perangkat menerima verifier yang sama.

Catatan untuk aplikasi Android: `SecretKeyFactory "PBKDF2WithHmacSHA256"` baru tersedia mulai API 26.
Untuk API 23-25 gunakan implementasi PBKDF2 sendiri di atas `Mac "HmacSHA256"` (dibahas di Tahap 10).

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

### Keterbatasan (dicatat juga di SECURITY.md, Tahap 7)
API key yang tertanam di aplikasi dapat diekstrak oleh pihak yang membongkar APK. Pihak tersebut dapat
memanggil endpoint ini dan menerima verifier, lalu menebak PIN secara offline (hanya 1.000.000 kemungkinan).
Pembatasan laju dan pencatatan pelanggaran di aplikasi hanya mengurangi, tidak menghilangkan, risiko ini.

## Endpoint admin (`/api/v1/admin/*`)
Semua endpoint admin dibatasi laju per IP. Sesi memakai cookie `__Host-admin_session`
(`HttpOnly; Secure; SameSite=Strict`). Metode pengubah state (POST) wajib header `X-CSRF-Token`
(dari respons login atau `GET /session`) dan, bila browser mengirim `Origin`, origin harus cocok.
Data admin (status PIN, riwayat, pergantian darurat) ditambahkan di Tahap 8 dan 9.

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
Nonce hanya berlaku sekali dan dipakai oleh pergantian darurat (Tahap 9).

### CORS
Tanpa `ALLOWED_ORIGIN`, tidak ada header CORS. Bila diatur, hanya origin yang sama persis yang menerima
`Access-Control-Allow-*`; preflight dari origin lain dijawab 403. Dashboard yang disajikan Worker yang sama (Tahap 8)
tidak memerlukan CORS.
