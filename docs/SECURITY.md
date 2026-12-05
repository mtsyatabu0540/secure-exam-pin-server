# SECURITY — Secure Exam PIN Server

## 1. Model ancaman (ringkas)
| Pihak | Kemampuan | Yang dilindungi |
|---|---|---|
| Siswa biasa | Mengetahui URL server, memakai HP sendiri (BYOD) | PIN keluar, dashboard admin |
| Siswa mahir | Membongkar APK, mengekstrak API key, memanggil API sendiri | PIN keluar (batas: lihat bagian 8) |
| Penyerang internet | Menebak token admin, mencoba replay/CSRF | Dashboard dan pergantian darurat |
| Kegagalan sistem | Cron gagal, D1 mati, Worker bermasalah | Ketersediaan PIN, PIN lama tidak berlaku lewat masa berlakunya |

## 2. Kontrol yang diterapkan (sesuai butir H)
1. **HTTPS**: Workers hanya melayani HTTPS; HSTS dikirim; cookie sesi `Secure`.
2. **Rahasia di Cloudflare Secrets**: `ADMIN_TOKEN`, `SESSION_SECRET`, `PIN_ENC_KEY`, `APP_API_KEY` (bagian 3).
3. **Tidak ada rahasia di repo**: `.gitignore` memblokir `.env`, `.dev.vars`, kunci; `.env.example` hanya nama.
4. **Tidak ada token admin di JavaScript frontend**: admin mengetik token di form login; server mengganti dengan cookie sesi `HttpOnly`.
5. **Validasi input**: tipe, panjang, pola (device ID, identitas admin, nonce), batas ukuran body 2 KB.
6. **Prepared statements** untuk semua query D1.
7. **Rate limiting**: binding Workers Rate Limiting (IP, perangkat, gagal API key, admin). Bersifat perkiraan per lokasi.
8. **Anti brute force admin**: 8 login gagal per IP dalam 15 menit mengunci IP itu (token benar pun ditolak selama terkunci);
   IP disimpan sebagai HMAC, bukan IP asli. Token admin minimal 32 karakter acak sehingga tidak bisa ditebak.
9. **Anti replay admin**: nonce sekali pakai (60 detik, disimpan sebagai hash, dipakai atomik) untuk aksi darurat; sesi
   bertanda tangan HMAC berumur 1 jam; CSRF token wajib untuk metode pengubah state.
10. **CORS terbatas**: tanpa `ALLOWED_ORIGIN` tidak ada header CORS sama sekali; bila diatur, hanya origin yang sama persis.
    Endpoint siswa tidak pernah diberi CORS.
11. **Tidak ada kebocoran PIN lewat error**: semua error berkode generik; PIN tidak pernah di-log.
12. **Tanpa stack trace**: pengecualian ditangkap di `index.ts` dan dijawab 500 generik.
13. **Audit log tanpa PIN**: `pin_rotation_logs` memuat tipe, waktu, identitas admin, status, deskripsi.
14. **Rotasi token admin**: bagian 4.
15. **Pemulihan gangguan**: bagian 5.

Tambahan: perbandingan token/kunci dalam waktu konstan; cookie `__Host-` (tanpa Domain, Path=/), `SameSite=Strict`;
pemeriksaan header `Origin` untuk metode pengubah state; PIN disimpan terenkripsi AES-256-GCM terikat ke barisnya;
`ADMIN_TOKEN`/`SESSION_SECRET` yang kosong atau pendek membuat endpoint admin gagal tertutup (500).

## 2b. Dashboard admin (Tahap 8)
- Halaman statis dengan CSP ketat (`script-src 'self'; style-src 'self'; frame-ancestors 'none'`): tanpa skrip/gaya inline,
  sehingga injeksi HTML tidak dapat menjalankan skrip. Semua data server dirender dengan `textContent`.
- Token admin hanya diketik di formulir dan dikosongkan segera setelah dikirim; tidak disimpan di localStorage/sessionStorage.
- PIN aktif diminta lewat `GET /api/v1/admin/pin` hanya saat tombol Tampilkan ditekan; disembunyikan otomatis setelah
  30 detik atau saat tab disembunyikan; tidak disimpan di storage; respons `no-store`.
- Hitung mundur memakai waktu server (bukan jam perangkat).
- Pembukaan PIN oleh admin saat ini belum masuk audit log (tabel audit hanya untuk pergantian PIN).

## 2c. Pergantian darurat (Tahap 9)
- `POST /api/v1/admin/emergency-rotate` berlapis: sesi + CSRF + origin, kunci brute force scope `emergency` (8 token salah per 15 menit
  per IP, disimpan sebagai HMAC), nonce sekali pakai, lalu token administrator diketik ulang (waktu konstan).
- Nonce dipakai **sebelum** token diperiksa, jadi pemegang sesi yang dicuri tidak bisa menebak token lewat endpoint ini tanpa meminta
  nonce baru tiap percobaan (dibatasi kunci dan limiter admin).
- Token salah dijawab 403 `TOKEN_INVALID` dan dicatat di riwayat (status `skipped`); percobaan terkunci tidak dicatat agar log tidak dibanjiri.
- Rotasi dan audit log ditulis dalam satu `db.batch()` atomik; dua pergantian bersamaan tidak membuat PIN ganda (yang kalah 409).
- PIN baru tidak dikembalikan lewat API pergantian dan tidak di-log; kolom `reason` dibersihkan dari karakter kontrol, maks 200 karakter,
  dan dirender dashboard dengan `textContent`.
- Keterbatasan: perangkat yang offline tetap memakai PIN lama sampai sinkron atau kedaluwarsa (bagian 8). Pencurian sesi + token admin
  tetap memungkinkan pergantian darurat; mitigasi: bagian 4 dan Cloudflare Access (bagian 7).
- Rincian: EMERGENCY_ROTATION.md.

## 3. Cloudflare Secrets
Buat nilai acak (PowerShell/cmd, Node terpasang):
```
node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"   # ADMIN_TOKEN, SESSION_SECRET, APP_API_KEY
node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"      # PIN_ENC_KEY
```
Gunakan nilai BERBEDA untuk tiap rahasia, dan nilai produksi berbeda dari nilai lokal.
Simpan salinan di password manager (terutama `PIN_ENC_KEY`).

Produksi (dijalankan pada Tahap 12 bersama deployment):
```
npx wrangler secret put ADMIN_TOKEN
npx wrangler secret put SESSION_SECRET
npx wrangler secret put APP_API_KEY
npx wrangler secret put PIN_ENC_KEY
```
Lokal: tulis di `.dev.vars` (tidak di-commit). `ENVIRONMENT=development` hanya di `.dev.vars`, tidak pernah di produksi.

## 4. Prosedur rotasi
**ADMIN_TOKEN** (rutin tiap beberapa bulan, atau segera bila bocor/ganti petugas):
1. Buat token baru; `npx wrangler secret put ADMIN_TOKEN`.
2. Ganti `SESSION_SECRET` juga (langkah di bawah) agar semua sesi lama langsung tidak berlaku.
3. Login ulang dengan token baru.

**SESSION_SECRET**: `npx wrangler secret put SESSION_SECRET` dengan nilai baru. Seluruh sesi admin langsung tidak sah
(sesi tidak disimpan di database, jadi ini satu-satunya cara mencabut sesi sebelum 1 jam).

**APP_API_KEY** (butuh rilis aplikasi baru, jadi dilakukan dengan masa transisi):
1. Salin nilai lama ke `APP_API_KEY_PREVIOUS` (`wrangler secret put`).
2. Atur `APP_API_KEY` ke nilai baru. Kedua kunci diterima.
3. Rilis APK dengan kunci baru; tunggu sampai semua siswa memperbarui.
4. Hapus `APP_API_KEY_PREVIOUS` (`npx wrangler secret delete APP_API_KEY_PREVIOUS`).

**PIN_ENC_KEY**: mengganti kunci membuat PIN yang sudah tersimpan tidak bisa didekripsi (dashboard tidak bisa menampilkannya),
sedangkan verifier ke aplikasi tetap berjalan. Setelah mengganti kunci, jalankan Ganti PIN Darurat (Tahap 9) agar PIN
baru terenkripsi dengan kunci baru. Lakukan di luar jam ujian.

## 5. Pemulihan gangguan
| Gangguan | Dampak | Penanganan |
|---|---|---|
| Cron utama gagal | PIN hari itu belum ada | Cron cadangan 15 menit membuatnya otomatis. PIN kemarin tidak disajikan lewat `expires_at`. Bila perlu: Ganti PIN Darurat. |
| D1 tidak tersedia | API siswa 503; admin 503 | Aplikasi memakai PIN lokal selama berlaku. Setelah pulih, cron cadangan memastikan PIN ada. Bila data rusak: D1 Time Travel (`npx wrangler d1 time-travel`), cek dokumentasi Cloudflare untuk sintaks terbaru. Ekspor berkala: `npx wrangler d1 export`. |
| Worker bermasalah setelah deploy | Layanan error | `npx wrangler rollback` ke versi sebelumnya. |
| Rahasia bocor | Tergantung rahasia | Ganti rahasia itu (bagian 4) dan, bila PIN mungkin terlihat pihak lain, lakukan Ganti PIN Darurat. |
| `PIN_ENC_KEY` hilang | PIN tersimpan tak terbaca | Ganti `PIN_ENC_KEY`, lakukan Ganti PIN Darurat. |
| Admin terkunci (percobaan gagal dari IP yang sama) | Tidak bisa login 15 menit | Tunggu, atau login dari jaringan lain. Atau hapus catatan: `npx wrangler d1 execute DB --remote --command "DELETE FROM auth_attempts"`. |

## 6. Kebersihan log
Jangan menambahkan `console.log` yang memuat PIN, token, cookie, header `X-App-Key`, atau isi body login.
Pesan error hanya berisi kode tetap (`CONFIG_ERROR`, `ROTATION_ERROR`, dst.).

## 7. Cloudflare Access (disarankan)
Untuk lapisan ekstra, letakkan `/admin*` dan `/api/v1/admin/*` di belakang Cloudflare Access (Zero Trust, ada paket gratis)
sehingga hanya akun tertentu yang dapat menjangkau halaman login. Ini memerlukan domain/zona di Cloudflare dan bisa
ditambahkan tanpa mengubah kode.

## 8. Keterbatasan yang diketahui
- **API key aplikasi dapat diekstrak** dari APK. Pihak yang melakukannya bisa memanggil `/api/v1/pin/current`, menerima
  verifier, lalu menebak PIN 6 digit (1.000.000 kemungkinan) secara offline. Pembatasan laju hanya memperlambat.
  PIN harian menyempitkan jendela penyalahgunaan; pelanggaran tetap tercatat oleh aplikasi.
- **Penyimpanan lokal tidak mutlak aman**: pengguna yang memiliki akses penuh ke perangkat (root) bisa membaca penyimpanan aplikasi.
- **Perangkat offline dengan PIN lama tidak bisa dicabut** dari server; hanya masa berlaku dan sinkronisasi berikutnya yang membatasi.
- **Kunci per IP di jaringan sekolah**: banyak orang berbagi satu IP publik. Seseorang yang sengaja gagal login 8 kali dapat mengunci
  login dari IP sekolah selama 15 menit; admin dapat login dari jaringan lain. Cloudflare Access (bagian 7) menghilangkan risiko ini.
  Hal yang sama berlaku untuk kunci pergantian darurat (scope terpisah, hanya bisa dipicu oleh pemegang sesi admin).
- **Sesi stateless**: logout hanya menghapus cookie di browser; sesi yang sudah dicuri tetap berlaku sampai habis (1 jam) kecuali `SESSION_SECRET` diganti.
- **Rate limiting Workers bersifat perkiraan** dan terpisah di tiap lokasi Cloudflare.
- Jam perangkat dan cache offline: INTEGRATION_GUIDE.md bagian 4-5.
