# PROJECT_CONTEXT — Secure Exam PIN Server

## 1. Identitas
Nama: Secure Exam PIN Server. Repo: mtsyatabu0540/secure-exam-pin-server (Private).
Terpisah dari repo aplikasi Secure Exam Browser; tidak boleh digabung.

## 2. Tujuan
Menyediakan satu PIN keluar 6 digit untuk semua HP siswa. Berganti otomatis tiap
00.00 WIB, dapat diganti darurat oleh admin. Aplikasi mengambil saat online dan
memakainya saat offline sampai kedaluwarsa.

## 3. Arsitektur
HP siswa --HTTPS--> Cloudflare Worker --> D1 + Secrets
Admin (browser) --HTTPS--> Worker (/admin statis + /api/v1/admin/*)
Cron Trigger -> scheduled() -> membuat PIN harian (idempoten)

## 4. Teknologi
TypeScript, Cloudflare Workers, D1, Secrets, Cron Triggers, Wrangler,
Vitest (@cloudflare/vitest-pool-workers).

## 5. Struktur folder
src/index.ts (entry), src/router.ts, src/types.ts, src/routes/health.ts,
src/lib/{response,time,crypto}.ts, src/services/pin-rotation.ts, src/db/schema.ts, migrations/0001_init.sql, src/{services,middleware} (menyusul),
public/admin, migrations, test, docs

## 6. Keputusan desain (disetujui di Tahap 1)
- K1: PIN random (crypto.getRandomValues, rejection sampling, tolak pola mudah).
  D1 menyimpan PIN terenkripsi AES-256-GCM (kunci PIN_ENC_KEY) untuk tampilan admin
  + hash PBKDF2. Ke aplikasi dikirim verifier (salt, iterasi, hash, masa berlaku),
  bukan PIN polos.
- K2: Perlindungan endpoint siswa berlapis: API key aplikasi, device ID acak per
  instalasi, rate limit per perangkat dan IP; Play Integrity opsional kemudian.
  Risiko sisa: siapa pun yang meniru aplikasi dapat mengambil PIN (dicatat di SECURITY.md).
- K3: Admin login dengan ADMIN_TOKEN (diketik, tidak ada di frontend) -> cookie sesi
  HttpOnly/Secure/SameSite=Strict. Pergantian darurat: input ulang token + nonce
  sekali pakai. Cloudflare Access dipertimbangkan di Tahap 7.
- K4: period_key unik + insert idempoten; indeks unik parsial status=active;
  pergantian lewat db.batch() atomik; API tidak melayani PIN yang expires_at-nya lewat;
  cron utama 17:00 UTC + cron cadangan tiap 15 menit (idempoten; memulihkan PIN bila run utama gagal).
- K5: Rate Limiting binding Workers; lockout brute force admin lewat tabel D1.

## 6b. Daftar API (saat ini)
- GET /api/v1/health — publik, tanpa data PIN. Mengembalikan status, server_time (WIB), server_time_utc, timezone.
- Endpoint lain: 404 generik. Format error: {success:false, error:{code,message}}.

## 7. Database
Tabel: pin_settings, pin_rotation_logs, admin_nonces, auth_attempts (migrations/0001_init.sql).
Detail dan aturan layanan: docs/DATABASE_SCHEMA.md. Waktu = epoch detik UTC.
Perubahan dari rancangan Tahap 1: kolom `version` diganti memakai `id` sebagai pin_version;
tambah `period_key` + `sequence` (idempotensi cron, banyak pergantian darurat per hari).
PBKDF2 di Workers dibatasi 100.000 iterasi (sepengetahuan saya; dikonfirmasi di Tahap 5).

## 7b. Mekanisme PIN (Tahap 5)
- Generator: crypto.getRandomValues + rejection sampling (tanpa modulo bias). Ditolak: <4 digit unik,
  urutan naik/turun 4+, blok berulang (121212, 123123), palindrom.
- Penyimpanan: AES-256-GCM (kunci PIN_ENC_KEY, 32 byte base64), AAD = "period_key:sequence" sehingga
  ciphertext tidak bisa dipindah ke baris lain; format "v1." + base64(iv||ciphertext). Hash PBKDF2-SHA256,
  salt 16 byte, 100.000 iterasi, keluaran 32 byte (base64).
- Rotasi otomatis (ensureDailyPin): period_key = tanggal WIB; issued_at = 00.00 WIB, expires_at = +24 jam.
  Satu db.batch() atomik: expire PIN lama, supersede sisa aktif (anomali), insert PIN baru; semua dijaga
  NOT EXISTS(period_key) sehingga cron ganda/balapan tidak membuat PIN ganda atau mematikan PIN pemenang.
  Cron terlambat tidak menimpa PIN darurat pada tanggal yang sama.
- Kegagalan: log 'failed' dengan kode generik (CONFIG_ERROR / ROTATION_ERROR), maks 1 per jam; run cron
  dilempar sebagai gagal; cron cadangan mencoba lagi. PIN lama tetap tidak berlaku setelah expires_at
  (API Tahap 6 memeriksa expires_at; housekeeping menandai expired).
- Housekeeping tiap run: tandai expired, hapus admin_nonces kedaluwarsa, hapus auth_attempts > 7 hari.
- Retry yang tidak membuat apa-apa (PIN sudah ada) tidak ditulis ke log.

## 8. Aturan keamanan
Tanpa rahasia di repo; PIN tidak pernah di log; prepared statements; HTTPS; CORS ketat;
error generik tanpa stack trace.

## 9. Keterbatasan
Perangkat offline dengan PIN lama tidak dapat dicabut dari server; hanya masa berlaku
dan sinkronisasi saat online berikutnya yang membatasi.

## 10. Progres
- [x] Tahap 1 — Analisis dan arsitektur (disetujui)
- [x] Tahap 2 — Repo dan struktur folder (file dasar dibuat)
- [x] Tahap 3 — Worker dan API dasar (health check, router, format respons, util waktu WIB)
- [x] Tahap 4 — Database D1 (migrasi 0001, binding DB, tipe baris)
- [x] Tahap 5 — PIN otomatis + Cron (generator CSPRNG, AES-GCM, PBKDF2, rotasi idempoten, cron)
- [ ] Tahap 6 — API PIN untuk siswa
- [ ] Tahap 7 — Keamanan dan Secrets
- [ ] Tahap 8 — Dashboard admin
- [ ] Tahap 9 — Pergantian darurat
- [ ] Tahap 10 — Dokumentasi integrasi
- [ ] Tahap 11 — Pengujian menyeluruh
- [ ] Tahap 12 — Deployment dan verifikasi

## 11. Tahap berikutnya
Tahap 6: GET /api/v1/pin/current untuk aplikasi siswa (verifier PBKDF2, waktu server, masa berlaku, pin_version), validasi API key + device ID, rate limiting.
