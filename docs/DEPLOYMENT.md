# DEPLOYMENT — Secure Exam PIN Server

Panduan Tahap 12: dari kode di repo sampai server produksi yang terverifikasi.
Perintah ditulis untuk **PowerShell di Windows** (di Linux/macOS ganti `curl.exe` dengan `curl`).
Jalankan dari folder proyek. Kerjakan berurutan; jangan lanjut bila satu langkah gagal.

Alamat produksi (subdomain akun): `https://secure-exam-pin-server.mtsyatabu.workers.dev`
(nama Worker diambil dari `name` di `wrangler.toml`; alamat pastinya dicetak oleh `wrangler deploy`).

> **Aturan rahasia.** Jangan tempel ADMIN_TOKEN, APP_API_KEY, PIN_ENC_KEY, atau SESSION_SECRET ke chat, issue,
> commit, atau screenshot. Simpan di pengelola kata sandi. Rahasia hanya masuk lewat `wrangler secret put`.

---

## 0. Prasyarat

| Hal | Keterangan |
|---|---|
| Akun Cloudflare | D1 `secure-exam-pin-db` sudah ada; `database_id` di `wrangler.toml` sudah benar |
| Node.js + npm | `npm install` sudah dijalankan di folder proyek |
| Paket Workers | Lihat bagian 1 (batas CPU): **paket Free dibatasi 10 ms CPU per invokasi** |
| Pengelola kata sandi | Untuk menyimpan 4 rahasia produksi |

**Batas CPU (penting).** Pembuatan PIN (cron harian dan pergantian darurat) menjalankan PBKDF2 100.000 iterasi.
Menurut dokumentasi Cloudflare, paket Free membatasi CPU 10 ms per request HTTP **dan per Cron Trigger**; paket Paid
30 detik (bawaan) dan 15 menit untuk Cron Trigger. Waktu menunggu D1/jaringan tidak dihitung, tetapi komputasi kriptografi dihitung.
Tes lokal tidak memberlakukan batas ini, jadi **hanya produksi yang bisa membuktikannya** (langkah V3 dan V8).
Endpoint siswa (`/api/v1/pin/current`) tidak menjalankan PBKDF2, jadi aman di paket Free; yang berisiko hanya cron dan pergantian darurat.
Bila V3/V8 gagal dengan "Exceeded CPU Time Limits", pindah ke **Workers Paid** (US$5/bulan) lalu ulangi verifikasi.
Lihat tabel masalah di bagian 7.

---

## 1. Pemeriksaan sebelum deploy

```powershell
git status                      # harus bersih; semua perubahan sudah di-push
npm test                        # 348/348 lulus
npm run typecheck               # tanpa error
npm audit --omit=dev            # kerentanan pada paket yang ikut produksi
```

`npm audit --omit=dev` diharapkan `found 0 vulnerabilities`: proyek tidak punya dependensi runtime (semua `devDependencies`,
dan bundel Worker hanya berisi kode di `src/`). Temuan `npm audit` biasa (tanpa `--omit=dev`) berasal dari perkakas
pengembangan (wrangler, vitest, dsb.) dan tidak ikut terdeploy. Jangan jalankan `npm audit fix --force`.

Periksa `wrangler.toml`:
- `name`, `database_name`, `database_id` benar.
- `[triggers] crons = ["0 17 * * *", "*/15 * * * *"]` (17.00 UTC = 00.00 WIB, ditambah cadangan tiap 15 menit).
- `[[ratelimits]]` namespace_id 7101–7104 harus unik di akun Anda (dibagi antar-Worker di akun yang sama).
  Bila akun sudah memakai angka itu untuk Worker lain, ganti.
- **Tidak ada** rahasia, dan `ENVIRONMENT` **tidak** diatur (kosong = mode produksi: cookie `__Host-` + Secure).
- `ALLOWED_ORIGIN` dibiarkan kosong: dashboard dilayani dari origin yang sama dengan API, jadi CORS tidak diperlukan.

## 2. Masuk ke Cloudflare

```powershell
npx wrangler login
npx wrangler whoami
```

Pastikan akun yang tampil adalah akun pemilik D1. Bila akun Anda lebih dari satu, atur
`$env:CLOUDFLARE_ACCOUNT_ID = "<id akun>"` pada sesi PowerShell ini.

## 3. Migrasi database remote

Jalankan **sebelum** deploy supaya tabel sudah ada ketika cron pertama berjalan.

```powershell
npx wrangler d1 migrations list secure-exam-pin-db --remote
npx wrangler d1 migrations apply secure-exam-pin-db --remote
npx wrangler d1 execute secure-exam-pin-db --remote --command "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
```

Hasil akhir harus memuat: `admin_nonces`, `auth_attempts`, `pin_rotation_logs`, `pin_settings` (dan `d1_migrations`).
Perintah `apply` aman diulang; migrasi yang sudah terpasang dilewati. `wrangler` meminta konfirmasi sebelum menerapkan.

## 4. Deploy pertama

```powershell
npm run deploy
```

Catat alamat yang dicetak (`https://secure-exam-pin-server.<subdomain>.workers.dev`) dan baris `schedule: 0 17 * * *` / `*/15 * * * *`.
Sampai rahasia dipasang (langkah 5), server **gagal tertutup**: login admin dan API siswa mengembalikan 500 dan cron mencatat
`CONFIG_ERROR`. Itu perilaku yang diharapkan, bukan kerusakan.

Simpan alamat untuk langkah berikutnya:

```powershell
$URL = "https://secure-exam-pin-server.mtsyatabu.workers.dev"   # ganti bila alamat yang dicetak berbeda
```

## 5. Pasang rahasia produksi

### 5.1 Buat nilai (acak, kuat)

```powershell
# PIN_ENC_KEY: tepat 32 byte, base64 (WAJIB format ini)
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
# APP_API_KEY: 43 karakter
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
# SESSION_SECRET: 64 karakter
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
# ADMIN_TOKEN: minimal 32 karakter. Boleh acak seperti di atas (simpan di pengelola kata sandi),
# atau frasa sandi panjang yang mudah Anda ketik (maks. 256 karakter).
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"
```

Simpan keempat nilai di pengelola kata sandi **sebelum** memasangnya.
- **PIN_ENC_KEY hilang/berubah** → PIN yang sudah tersimpan tidak terbaca admin (`PIN_UNREADABLE`); pulihkan dengan Ganti PIN Darurat. Tetap simpan cadangannya.
- **APP_API_KEY** akan tertanam di aplikasi siswa; siapa pun yang membongkar aplikasi dapat membacanya (risiko K2 di `SECURITY.md`).

### 5.2 Pasang

```powershell
npx wrangler secret put PIN_ENC_KEY
npx wrangler secret put APP_API_KEY
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put SESSION_SECRET
npx wrangler secret list
```

Tempel nilainya saat diminta (input tidak ditampilkan). `secret list` hanya menampilkan **nama**; harus ada empat.
Tiap `secret put` membuat versi baru secara otomatis; tidak perlu deploy ulang.
Jangan atur `ENVIRONMENT`, `ALLOWED_ORIGIN`, atau `APP_API_KEY_PREVIOUS` sekarang.

---

## 6. Verifikasi (V1–V10)

### V1. Server hidup
```powershell
curl.exe -s "$URL/api/v1/health"
```
Harapan: `{"success":true,"status":"ok",...,"timezone":"Asia/Jakarta"}` dan tidak ada data PIN.

### V2. Endpoint siswa menolak tanpa kunci
```powershell
curl.exe -s -w "`n%{http_code}`n" "$URL/api/v1/pin/current"
```
Harapan: 401 `UNAUTHORIZED`. Dengan `X-App-Key` salah: 401 juga.

### V3. PIN pertama dibuat oleh cron (membuktikan cron + batas CPU)
Setelah rahasia terpasang, cron cadangan berjalan paling lama 15 menit kemudian. Tunggu, lalu:

```powershell
npx wrangler d1 execute secure-exam-pin-db --remote --command "SELECT id, period_key, sequence, rotation_type, status, datetime(issued_at+25200,'unixepoch') AS issued_wib, datetime(expires_at+25200,'unixepoch') AS expires_wib FROM pin_settings ORDER BY id DESC LIMIT 3"
npx wrangler d1 execute secure-exam-pin-db --remote --command "SELECT id, rotation_type, status, description, datetime(created_at+25200,'unixepoch') AS at_wib FROM pin_rotation_logs ORDER BY id DESC LIMIT 5"
```
Harapan: satu baris `auto`, `active`, `period_key` = tanggal WIB hari ini, `issued` = 00:00 WIB hari ini, `expires` = 00:00 WIB besok;
log `success` "Pergantian otomatis harian". (Query ini tidak menampilkan nilai PIN.)

Bila **kosong** setelah 20 menit: periksa
```powershell
npx wrangler tail --format pretty
```
(biarkan berjalan melewati menit 00/15/30/45) dan dashboard Cloudflare → Workers & Pages → Worker ini → Metrics → Errors.
`Exceeded CPU Time Limits` = batas CPU paket Free terlampaui → lihat bagian 7. `CONFIG_ERROR` di log = rahasia belum benar (terutama `PIN_ENC_KEY` harus 32 byte base64).

### V4. Endpoint siswa menyajikan verifier
```powershell
$APPKEY = Read-Host "APP_API_KEY"
curl.exe -s -H "X-App-Key: $APPKEY" -H "X-Device-Id: test-device-0123456789" "$URL/api/v1/pin/current"
```
Harapan: `success:true`, `pin_version`, objek `verifier` (PBKDF2-HMAC-SHA256, 100000), `expires_at` = 00:00 WIB besok,
**tanpa** kunci `pin` dan tanpa PIN 6 digit di mana pun. Tanpa `X-Device-Id` atau dengan id pendek: 400 `INVALID_DEVICE_ID`.

### V5. Dashboard dan CSP
Buka `$URL/admin/` di browser.
- Halaman login tampil; login dengan ADMIN_TOKEN berhasil.
- Kartu terisi: status PIN aktif, hitung mundur ke 00.00 WIB, riwayat berisi pembuatan otomatis, Worker/DB "ok".
- Tombol tampilkan PIN: PIN muncul, tersembunyi lagi setelah 30 detik; PIN **cocok** dengan yang dipakai verifier (lihat V9).
- F12 → Console: **tidak ada** pelanggaran CSP (tidak ada pesan "Refused to ..."). F12 → Application → Cookies: ada
  `__Host-admin_session` dengan HttpOnly dan Secure.

```powershell
curl.exe -sI "$URL/admin/"
```
Harapan: header `Content-Security-Policy` dari `public/_headers` ada.

### V6. Perlindungan login
Di jendela privat, coba token salah beberapa kali: 401. Setelah 8 kegagalan dalam 15 menit dari IP yang sama: 429 `TOO_MANY_ATTEMPTS`
walau token benar (tunggu 15 menit atau pakai jaringan lain). **Hati-hati: jangan mengunci diri sendiri sebelum ujian.**

### V7. Rate limit endpoint siswa
```powershell
1..14 | ForEach-Object { curl.exe -s -o NUL -w "%{http_code}`n" -H "X-App-Key: $APPKEY" -H "X-Device-Id: test-device-0123456789" "$URL/api/v1/pin/current" }
```
Harapan: awalnya 200, lalu 429 setelah kira-kira 10 permintaan per menit per perangkat. Batasnya per lokasi Cloudflare dan
bersifat perkiraan (bukan hitungan eksak), jadi jumlahnya bisa meleset sedikit. Munculnya 429 sudah membuktikan binding aktif.

### V8. Pergantian darurat (membuktikan batas CPU jalur admin)
**Lakukan hanya di luar jam ujian**, karena ini mengganti PIN hari ini.
Dashboard → Ganti PIN Darurat → alasan "uji penerapan" → ketik ulang token → konfirmasi.
Harapan: berhasil; riwayat menampilkan entri `emergency` dengan nama admin dan alasan; PIN lama tidak lagi berlaku.
Bila gagal 503/1102, lihat bagian 7. Ulangi V4: `pin_version` berubah dan `expires_at` tetap 00:00 WIB besok.
**Setelah V8, PIN berubah**: salt/hash dari V4 yang lama sudah milik PIN lama. Untuk V9, pakai PIN yang tampil di dashboard sesudah V8
(skrip V9 mengambil verifier terbaru sendiri, jadi aman).

### V9. PIN admin = verifier siswa (konsistensi)
Memastikan PIN yang tampil di dashboard cocok dengan verifier yang disajikan ke aplikasi. Pakai `scripts/verify-pin.mjs`:
skrip mengambil verifier **terbaru** sendiri, tanpa salin-tempel salt/hash, sehingga hasilnya tidak bergantung pada urutan V4/V8.

1. Dashboard → Tampilkan PIN. Catat angka **Versi** di kartu.
2. Jalankan (PIN diketik tanpa spasi):

```powershell
$env:SERVER_URL = $URL
$env:APP_KEY = Read-Host "APP_API_KEY"
$env:PIN = Read-Host "PIN dari dashboard"
node scripts/verify-pin.mjs
Remove-Item Env:APP_KEY, Env:PIN
```

Harapan: `pin_version` sama dengan **Versi** di kartu, dan `HASIL: COCOK`.
- `TIDAK COCOK` dengan `pin_version` sama seperti kartu: laporkan sebagai masalah nyata di server.
- `TIDAK COCOK` dengan `pin_version` berbeda dari kartu: ada pergantian di sela (cron atau darurat); tampilkan PIN lagi dan ulangi.
- `GAGAL: PIN harus tepat 6 digit`: ada spasi atau karakter tersembunyi pada PIN yang diketik.

Skrip tidak mencetak PIN maupun kunci. Tutup jendela PowerShell setelahnya.

### V10. Pergantian harian nyata (00.00 WIB)
Besok pagi (setelah 00.15 WIB): dashboard menunjukkan PIN baru `auto`, issued 00:00 WIB, dan riwayat memuat satu log `success`
dari cron (bukan dobel). Selama 7 hari pertama, lihat dashboard "gagal 24 jam" sebelum ujian penting.
Ini satu-satunya bukti bahwa cron utama 17:00 UTC berjalan sebagaimana mestinya.

---

## 7. Masalah umum

| Gejala | Penyebab paling mungkin | Tindakan |
|---|---|---|
| `Exceeded CPU Time Limits` / error 1102 saat cron atau darurat | Paket Free (10 ms CPU) | Upgrade ke Workers Paid, deploy ulang, ulangi V3/V8 |
| V3: tabel PIN kosong, log `CONFIG_ERROR` | `PIN_ENC_KEY` salah format (harus 32 byte base64) | `secret put PIN_ENC_KEY` ulang; cron berikutnya memulihkan |
| Login admin → 500 | `ADMIN_TOKEN`/`SESSION_SECRET` kosong atau < 32 karakter | Pasang ulang |
| API siswa → 500 | `APP_API_KEY` belum dipasang | Pasang |
| API siswa → 503 `PIN_UNAVAILABLE` | Belum ada PIN hari ini (cron belum jalan/gagal) | Tunggu cron cadangan ≤ 15 menit, atau Ganti PIN Darurat |
| Dashboard: "PIN tidak terbaca" (`PIN_UNREADABLE`) | `PIN_ENC_KEY` berubah setelah PIN dibuat | Ganti PIN Darurat (membuat PIN baru yang terbaca) |
| 429 `TOO_MANY_ATTEMPTS` di login | Lockout 8 gagal / 15 menit | Tunggu sesuai `Retry-After` |
| Deploy gagal di bagian `ratelimits` | namespace_id bentrok / wrangler lama | Ganti angka, `npm install -D wrangler@latest` |
| Dashboard kosong/CSP error | `public/_headers` atau asset tidak ikut terdeploy | Pastikan `[assets] directory = "./public"`, deploy ulang |

## 8. Operasional

### 8.1 Memantau
- Dashboard admin: status PIN, hitung mundur, riwayat, jumlah kegagalan 24 jam.
- `npx wrangler tail --format pretty`: log langsung (PIN tidak pernah dicetak; error bersifat generik).
- Cloudflare → Worker → Metrics: error, CPU, request. Kuota paket Free: 100.000 request/hari.
  Hitung kebutuhan: jumlah HP × jumlah sinkronisasi per hari (lihat jadwal di `INTEGRATION_GUIDE.md`).

### 8.2 Rotasi rahasia

| Rahasia | Cara | Dampak |
|---|---|---|
| `ADMIN_TOKEN` | `secret put ADMIN_TOKEN` **lalu** ganti `SESSION_SECRET` | Sesi lama dicabut; login ulang |
| `SESSION_SECRET` | `secret put SESSION_SECRET` | Semua sesi admin berakhir (pencabutan massal) |
| `APP_API_KEY` | 1) `secret put APP_API_KEY_PREVIOUS` (isi kunci lama), 2) `secret put APP_API_KEY` (kunci baru), 3) rilis aplikasi dengan kunci baru, 4) setelah semua HP diperbarui: `npx wrangler secret delete APP_API_KEY_PREVIOUS` | Tanpa gangguan selama transisi |
| `PIN_ENC_KEY` | `secret put PIN_ENC_KEY` lalu **segera** Ganti PIN Darurat | PIN lama tak terbaca admin; PIN baru terbaca |

### 8.3 Rollback dan cadangan

```powershell
npx wrangler deployments list
npx wrangler rollback                      # kembali ke versi sebelumnya (kode saja; D1 tidak berubah)
npx wrangler d1 time-travel info secure-exam-pin-db     # titik pemulihan D1 (masa simpan bergantung paket; cek dokumentasi Cloudflare)
npx wrangler d1 export secure-exam-pin-db --remote --output backup.sql
```
`backup.sql` berisi PIN **terenkripsi** dan hash; perlakukan sebagai rahasia, jangan di-commit (tambahkan ke `.gitignore`).
Tabel `pin_settings` pulih sendiri karena PIN baru dibuat tiap hari; kehilangan data lama tidak menghentikan layanan.

### 8.4 Pengaman tambahan (opsional)
Alamat `workers.dev` bersifat publik; admin dilindungi token + lockout + CSRF. Lapisan tambahan yang bisa diaktifkan:
Cloudflare Access untuk jalur `/admin` dan `/api/v1/admin/*` (butuh pengaturan di dashboard Cloudflare Zero Trust).

## 9. Hubungan dengan aplikasi Android

**Keputusan K6 (pemilik):** aplikasi **tidak punya PIN lokal**. Satu-satunya PIN keluar adalah PIN dari server (verifier), disimpan di HP
sampai 00.00 WIB dan berlaku online maupun offline. **HP wajib sinkronisasi:** aplikasi tidak boleh masuk mode ujian sebelum memiliki
verifier yang masih berlaku. Aturan ini menutup tiga situasi yang akan membuat HP terkunci tanpa jalan keluar: HP yang belum pernah online,
cache yang sudah lewat 00.00 WIB, dan data aplikasi yang terhapus atau di-reset.

Setelah V1–V9 lulus:
1. Isi `BASE_URL` = `$URL` dan `APP_API_KEY` di `~/.gradle/gradle.properties` (bukan di repo), sesuai `INTEGRATION_GUIDE.md`.
2. Uji di perangkat nyata, minimal lima skenario:
   - HP baru tanpa sinkronisasi → **tidak bisa** masuk mode ujian, dengan pesan yang jelas.
   - Online → verifier tersimpan; mode ujian bisa dimulai.
   - Matikan jaringan → PIN yang sama masih bisa dipakai untuk keluar.
   - Lewat 00.00 WIB tanpa sinkronisasi → PIN lama ditolak; masuk mode ujian berikutnya butuh sinkronisasi.
   - Hapus data aplikasi → wajib sinkronisasi lagi sebelum masuk mode ujian.
3. Prosedur hari ujian:
   - Pastikan semua HP sudah sinkron **sebelum** ujian dimulai; cek `/api/v1/health` dan dashboard (status PIN aktif) sebelum membagikan HP.
   - Gangguan server saat ujian tidak berdampak pada HP yang sudah punya verifier; HP tanpa verifier tidak bisa memulai.
   - **Ujian yang melewati 00.00 WIB:** PIN berganti, dan HP yang offline tidak bisa keluar dengan PIN lama (sudah kedaluwarsa)
     sampai online dan sinkron. Hindari jadwal yang melewati tengah malam atau pastikan konektivitas.

## 10. Daftar periksa go-live

- [ ] `npm test` 348/348, `npm run typecheck`, `npm audit --omit=dev` bersih
- [ ] Migrasi remote terpasang; 4 tabel ada
- [ ] 4 rahasia terpasang (`secret list`) dan tersimpan di pengelola kata sandi
- [ ] `ENVIRONMENT` dan `ALLOWED_ORIGIN` tidak diatur
- [ ] V1–V9 lulus; cron pertama membuat PIN (V3); batas CPU tidak terlampaui (V3, V8)
- [ ] V10 diamati sekali (pergantian 00.00 WIB berjalan, tanpa log ganda)
- [ ] Anda tahu cara Ganti PIN Darurat dan lokasi cadangan rahasia
- [ ] Kuota paket cukup untuk jumlah HP siswa
- [ ] Lima skenario uji HP di bagian 9 lulus (terutama: HP tanpa sinkronisasi tidak bisa masuk mode ujian)
