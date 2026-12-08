# PROJECT_CONTEXT — Secure Exam PIN Server

## 1. Identitas
Nama: Secure Exam PIN Server. Repo: mtsyatabu0540/secure-exam-pin-server (Private).
Terpisah dari repo aplikasi Secure Exam Browser; tidak boleh digabung.
Produksi: https://secure-exam-pin-server.mtsyatabu.workers.dev (Cloudflare Workers, subdomain akun mtsyatabu.workers.dev); dashboard di /admin/.

## 2. Tujuan
Menyediakan satu PIN keluar 6 digit untuk semua HP siswa. Berganti otomatis tiap
00.00 WIB, dapat diganti darurat oleh admin. Aplikasi mengambil saat online dan
menyimpannya sampai 00.00 WIB, sehingga PIN dapat dipakai baik online maupun offline.

## 3. Arsitektur
HP siswa --HTTPS--> Cloudflare Worker --> D1 + Secrets
Admin (browser) --HTTPS--> Worker (/admin statis + /api/v1/admin/*)
Cron Trigger -> scheduled() -> membuat PIN harian (idempoten)

## 4. Teknologi
TypeScript, Cloudflare Workers, D1, Secrets, Cron Triggers, Wrangler,
Vitest (@cloudflare/vitest-plugin).

## 5. Struktur folder
src/index.ts (entry), src/router.ts, src/types.ts, src/routes/health.ts,
src/lib/{response,time,crypto,security}.ts, src/routes/{pin-current,admin-auth,admin-data,admin-emergency}.ts,
src/services/{admin-auth,pin-rotation,emergency-rotation}.ts, src/middleware/{admin-guard,cors}.ts, src/db/schema.ts,
migrations/0001_init.sql, public/_headers, public/admin/{index.html,app.js,styles.css,emergency.css},
vitest.config.ts, test/{setup,helpers,env.d}.ts + 13 berkas *.test.ts + tsconfig.json,
scripts/verify-pin.mjs (memeriksa PIN dashboard terhadap verifier siswa di server),
docs/{API_DOCUMENTATION,DATABASE_SCHEMA,SECURITY,EMERGENCY_ROTATION,INTEGRATION_GUIDE,TESTING,DEPLOYMENT}.md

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
- K6 (diputuskan pemilik, Desember 2026): aplikasi menerima PIN (verifier) dari server saat HP online dan menyimpannya
  sampai 00.00 WIB; selama itu PIN yang sama berlaku online maupun offline.

## 6b. Daftar API (saat ini)
- GET /api/v1/health — publik, tanpa data PIN. Mengembalikan status, server_time (WIB), server_time_utc, timezone.
- GET /api/v1/pin/current — aplikasi siswa; header X-App-Key + X-Device-Id; mengirim verifier PBKDF2 (bukan PIN polos), pin_version, waktu server WIB, masa berlaku. Detail: docs/API_DOCUMENTATION.md.
- POST /api/v1/admin/login, POST /api/v1/admin/logout, GET /api/v1/admin/session, POST /api/v1/admin/nonce — lihat docs/API_DOCUMENTATION.md.
- GET /api/v1/admin/status, GET /api/v1/admin/pin, GET /api/v1/admin/history?limit= — wajib sesi, read-only.
- POST /api/v1/admin/emergency-rotate — pergantian darurat (Tahap 9): sesi + CSRF + nonce + token diketik ulang. Ringkasan: API_DOCUMENTATION.md; rincian: EMERGENCY_ROTATION.md.
- GET / -> 302 /admin/ ; /admin/ = dashboard (Static Assets).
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

## 7c. API siswa (Tahap 6)
- Urutan: limit IP -> API key (waktu konstan; gagal dibatasi lebih ketat) -> format device ID -> limit perangkat -> baca D1.
- Rate limit: binding Workers Rate Limiting ([[ratelimits]], namespace_id 7101-7104 harus unik di akun), per IP 300/60 dtk, per perangkat 10/60 dtk,
  gagal API key 5/60 dtk. Perkiraan dan per lokasi Cloudflare; gagal terbuka bila binding bermasalah.
- Tidak ada penulisan D1 per permintaan (melindungi kuota tulis D1 dari banjir permintaan); statistik
  permintaan dilihat di analitik Cloudflare. Penyimpanan "perangkat terakhir sinkron" ditunda (opsional).
- PIN lewat expires_at tidak pernah disajikan; tanpa PIN aktif -> 503 PIN_UNAVAILABLE.
- Android API 23-25: PBKDF2WithHmacSHA256 belum ada (mulai API 26); solusi di INTEGRATION_GUIDE.md (satu jalur kode di atas Mac HmacSHA256).

## 7d. Keamanan admin (Tahap 7)
- Rahasia: ADMIN_TOKEN, SESSION_SECRET (>= 32 karakter, gagal tertutup bila kosong/pendek), PIN_ENC_KEY, APP_API_KEY
  (+ APP_API_KEY_PREVIOUS opsional untuk transisi rotasi). ENVIRONMENT=development hanya lokal.
- Sesi: cookie __Host-admin_session (HttpOnly, Secure, SameSite=Strict), payload ditandatangani HMAC-SHA256, berlaku 1 jam,
  tanpa state di D1. Pencabutan massal = ganti SESSION_SECRET. CSRF token (dari login/GET session) wajib untuk POST.
- Brute force: 8 gagal/15 menit per IP (hash HMAC) -> kunci; token benar pun ditolak saat terkunci. Limiter admin per IP.
  Hanya kegagalan yang dihitung (login berhasil tidak mengulang hitungan).
- Anti-replay: nonce 60 detik, disimpan sebagai hash, dipakai atomik (UPDATE ... used_at IS NULL).
- CORS: hanya ALLOWED_ORIGIN yang cocok persis; endpoint siswa tanpa CORS.
- Dokumen: docs/SECURITY.md (kontrol, rotasi, pemulihan, keterbatasan).

## 7e. Dashboard (Tahap 8)
- Vanilla HTML/CSS/JS tanpa build, di public/admin; CSP ketat lewat public/_headers (tanpa inline).
- Kartu: status PIN, PIN aktif (tersembunyi, tampil 30 dtk), pergantian berikutnya (hitung mundur dari waktu server),
  masa berlaku, pergantian terakhir, status server (Worker/DB/gagal 24 jam), riwayat. Responsif, mode terang/gelap.
- Sesi habis (401) -> kembali ke login; auto-refresh 60 dtk. PIN ditampilkan apa adanya (6 digit, tanpa pengelompokan).

## 7f. Pergantian darurat (Tahap 9)
- Endpoint: POST /api/v1/admin/emergency-rotate {token, nonce, reason?}. Urutan: sesi+CSRF+origin -> lockout scope 'emergency'
  (8 gagal/15 menit per IP, hash) -> nonce dipakai atomik (sebelum token diperiksa, jadi tidak ada oracle tebak token)
  -> token diketik ulang (waktu konstan) -> rotasi.
- Token salah = 403 TOKEN_INVALID (bukan 401, supaya dashboard tidak mengira sesi habis); dicatat di riwayat status 'skipped'.
- Rotasi (services/emergency-rotation.ts): satu db.batch(): PIN aktif -> superseded, insert PIN darurat
  (rotation_type 'emergency', sequence = tertinggi hari itu + 1, issued_at = sekarang, expires_at = 00.00 WIB berikutnya),
  log audit success + admin_identifier. Semua statement dijaga "sequence tertinggi masih sama"; balapan -> 409 ROTATION_CONFLICT tanpa perubahan.
- PIN tidak dikembalikan dan tidak di-log; admin melihatnya lewat GET /admin/pin. Kegagalan sistem dicatat 'failed' dengan kode generik.
- Cron/ensureDailyPin tidak menimpa PIN darurat (baris period_key sudah ada).
- Dashboard: tombol aktif -> dialog (alasan opsional, token diketik ulang, centang konfirmasi) -> minta nonce -> kirim.
  File: public/admin/emergency.css (gaya dialog), logika di app.js.
- Uji manual pemilik: sesuai harapan (Desember 2026). Perilaku API-nya juga tercakup tes otomatis (7h).

## 7g. Dokumentasi integrasi (Tahap 10)
- docs/INTEGRATION_GUIDE.md: kontrak yang dipakai aplikasi, validasi respons (algoritma, iterasi 100000-1000000, panjang salt/hash),
  PBKDF2-HMAC-SHA256 satu jalur di atas Mac HmacSHA256 untuk semua API 23+, test vector (PIN 482915, salt 01..10 heksa, 100000 iterasi),
  cache verifier tunggal, waktu tepercaya (elapsedRealtime; setelah reboot jam dinding hanya bila tidak mundur dari waktu sinkron),
  jadwal sinkronisasi, tabel error, device ID UUID, API key lewat ~/.gradle/gradle.properties (bukan repo).
- Test vector dihitung dengan hashlib.pbkdf2_hmac dan dicocokkan dengan padanan algoritma Kotlin di Python; kode Kotlin sendiri BELUM dikompilasi/diuji.
  Nilai yang sama kini juga dikunci di test/crypto.test.ts (hasil dari kode TypeScript server cocok dengan Python).
- API_DOCUMENTATION.md dan SECURITY.md sudah memuat pergantian darurat; EMERGENCY_ROTATION.md tetap menyimpan rincian.
- Keputusan pemilik: PIN dari server disimpan di aplikasi sampai 00.00 WIB dan berlaku online maupun offline (K6).
  MASIH TERBUKA (perlu ditegaskan sebelum pekerjaan di repo aplikasi): apakah PIN bawaan/kustom lokal tetap ada sebagai cadangan.
  Usulan sebelumnya: Keluar Ujian = cocok dengan salah satu (verifier server yang masih berlaku, atau PIN lokal sebagai cadangan);
  Hapus Riwayat dan Ganti PIN tetap lokal; PinAttemptPolicy/PinPromptDialog/pencatatan ADMIN_PIN_* tetap dipakai.

## 7h. Pengujian (Tahap 11)
- Vitest di runtime Workers asli (workerd) lewat @cloudflare/vitest-plugin; D1 lokal; tanpa wrangler.toml/.dev.vars (binding dan rahasia tes
  eksplisit di vitest.config.ts dan test/helpers.ts). miniflare memakai compatibilityFlags nodejs_compat (menghilangkan peringatan node:inspector dari internal Vitest).
  fileParallelism=false (satu D1 bersama); setiap tes mulai dari DB kosong (test/setup.ts -> resetDb).
- 13 berkas tes, 348 tes, LULUS semua (Desember 2026): crypto, time, security, schema (constraint D1), pin-rotation, emergency-rotation, lifecycle (multi-hari),
  pin-current, admin-auth, admin-data, admin-emergency, no-pin-leak, router. Perintah: `npm test`. Panduan: docs/TESTING.md.
- Double di helpers: brokenDb, failingBatchDb, racingDb (mensimulasikan balapan), fakeLimiter, throwingLimiter; pesan error palsu memuat "boom" agar kebocoran terdeteksi.
- Pelajaran dari putaran pertama (4 tes gagal, semuanya salah di tes, bukan di server): jangan mengubah karakter TERAKHIR tanda tangan base64url
  (sebagian bitnya tidak terpakai; pakai tamperCookie di helpers); filter auth_attempts per scope; simpan referensi spy console.error; hindari Proxy yang melempar (unhandled rejection).
- Temuan baca kode (tidak merusak): di isWeakPin aturan blok berulang/palindrom/121212 selalu sudah tertangkap aturan "<4 digit unik" (redundan, boleh disederhanakan).
- Yang tidak bisa dibuktikan tes lokal (dibuktikan di produksi, 7i): Rate Limiting binding sungguhan, Cron Trigger sungguhan, D1 remote, batas CPU Workers, CSP dashboard di browser; kode Kotlin (repo aplikasi).
- Catatan npm: `npm audit` biasa melaporkan 3 kerentanan high dari perkakas pengembangan (belum diperiksa rinci; jangan `npm audit fix --force`).
  Pemeriksaan yang relevan untuk produksi: `npm audit --omit=dev` (proyek tanpa dependensi runtime; bundel Worker hanya berisi src/).

## 7i. Deployment dan verifikasi (Tahap 12)
- docs/DEPLOYMENT.md: pemeriksaan pra-deploy, migrasi D1 remote, deploy, 4 secret (PIN_ENC_KEY 32 byte base64, APP_API_KEY, ADMIN_TOKEN >= 32 karakter, SESSION_SECRET >= 32 karakter),
  verifikasi V1-V10, tabel masalah, rotasi rahasia, rollback/cadangan, daftar periksa go-live. Perintah untuk PowerShell/Windows.
- Konfigurasi produksi: ENVIRONMENT dan ALLOWED_ORIGIN tidak diatur (dashboard satu origin dengan API); cron "0 17 * * *" dan "*/15 * * * *".
- Hasil: pemilik melaporkan (8 Des 2026) hasil deploy dan verifikasi sesuai semua. Rincian per langkah tidak dikirim ke sesi ini; yang tersirat dan sesuai catatan:
  cron/pembuatan PIN dan pergantian darurat berjalan di produksi, jadi batas CPU Workers tidak terlampaui pada paket yang dipakai pemilik (paket tidak dicatat).
- Peristiwa V9: awalnya hash dari V4 dan V9 tidak sama. Penyebab tidak dibuktikan; dugaan: V8 (pergantian darurat) dijalankan sebelum V9 sehingga salt/hash V4 milik PIN lama, atau salah salin.
  Kode server konsisten (tes admin-data dan admin-emergency memeriksa PIN admin vs verifier). scripts/verify-pin.mjs ditambahkan agar pemeriksaan tidak bergantung salin-tempel.
- TINDAK LANJUT DOKUMEN: V9 di DEPLOYMENT.md masih memakai perintah node manual dengan salt hasil V4; ganti dengan scripts/verify-pin.mjs dan tegaskan bahwa V9 dijalankan SEBELUM V8 (atau ulangi V4 sesudah V8).

## 8. Aturan keamanan
Tanpa rahasia di repo; PIN tidak pernah di log; prepared statements; HTTPS; CORS ketat;
error generik tanpa stack trace.

## 9. Keterbatasan
Perangkat offline dengan PIN lama tidak dapat dicabut dari server; hanya masa berlaku
dan sinkronisasi saat online berikutnya yang membatasi.
APP_API_KEY tertanam di aplikasi dan dapat diekstrak (K2); alamat workers.dev bersifat publik (admin dilindungi token + lockout + CSRF; Cloudflare Access opsional).

## 10. Progres
- [x] Tahap 1 — Analisis dan arsitektur (disetujui)
- [x] Tahap 2 — Repo dan struktur folder (file dasar dibuat)
- [x] Tahap 3 — Worker dan API dasar (health check, router, format respons, util waktu WIB)
- [x] Tahap 4 — Database D1 (migrasi 0001, binding DB, tipe baris)
- [x] Tahap 5 — PIN otomatis + Cron (generator CSPRNG, AES-GCM, PBKDF2, rotasi idempoten, cron)
- [x] Tahap 6 — API PIN untuk siswa (GET /api/v1/pin/current, API key, device ID, rate limit)
- [x] Tahap 7 — Keamanan dan Secrets (login admin + sesi, CSRF, nonce, lockout, CORS, SECURITY.md)
- [x] Tahap 8 — Dashboard admin (login, status, PIN tersembunyi/tampil, hitung mundur, riwayat)
- [x] Tahap 9 — Pergantian darurat (uji manual pemilik sesuai harapan)
- [x] Tahap 10 — Dokumentasi integrasi (INTEGRATION_GUIDE.md, API_DOCUMENTATION.md, SECURITY.md, EMERGENCY_ROTATION.md)
- [x] Tahap 11 — Pengujian menyeluruh (348/348 lulus)
- [x] Tahap 12 — Deployment dan verifikasi (produksi berjalan; hasil sesuai laporan pemilik, 8 Des 2026)

Server selesai dan berjalan. Pekerjaan berikutnya ada di luar repo ini (aplikasi) dan pemeliharaan.

## 11. Langkah berikutnya
1. Putuskan sisa K6: apakah PIN lokal (bawaan/kustom) tetap sebagai cadangan di aplikasi, lalu integrasikan di repo aplikasi Secure Exam Browser sesuai docs/INTEGRATION_GUIDE.md
   (isi BASE_URL dan APP_API_KEY lewat ~/.gradle/gradle.properties; kompilasi dan uji kode Kotlin di perangkat nyata, termasuk skenario offline dan lewat 00.00 WIB).
2. Perbarui V9 di docs/DEPLOYMENT.md (lihat 7i).
3. Pantau beberapa hari pertama: dashboard (gagal 24 jam), pergantian 00.00 WIB tanpa log ganda, kuota paket Workers/D1 terhadap jumlah HP siswa.
4. Rotasi rahasia terjadwal sesuai docs/DEPLOYMENT.md §8.2; simpan cadangan PIN_ENC_KEY, ADMIN_TOKEN, APP_API_KEY di pengelola kata sandi.
5. Opsional: sederhanakan isWeakPin (7h); Cloudflare Access untuk /admin; Play Integrity (K2).
