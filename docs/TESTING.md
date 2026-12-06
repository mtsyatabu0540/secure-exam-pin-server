# TESTING — Secure Exam PIN Server

Tes memakai Vitest di runtime Workers asli (`workerd`) dengan D1 lokal, lewat paket
`@cloudflare/vitest-plugin`. Tidak ada koneksi ke Cloudflare dan tidak memakai `.dev.vars`
atau `wrangler.toml`: semua binding dan rahasia tes ditentukan di `vitest.config.ts` dan
`test/helpers.ts` (nilai palsu khusus tes).

## Menjalankan

```bash
npm install
npm install -D vitest @cloudflare/vitest-plugin   # sekali saja, bila belum ada di package.json
npm test                # semua tes
npm run test:watch      # mode pantau
npx vitest run test/pin-current.test.ts           # satu berkas
npm run typecheck       # tsc untuk src/
npm run typecheck:test  # tsc untuk test/ (opsional)
```

## Susunan

| Berkas | Yang diuji |
|---|---|
| `crypto.test.ts` | Generator PIN (CSPRNG, rejection sampling, pola lemah), AES-256-GCM + AAD, PBKDF2 + test vector, `buildPinRecord` |
| `time.test.ts` | Zona WIB, `period_key`, batas 00.00 WIB, akhir bulan/tahun |
| `security.test.ts` | Perbandingan waktu konstan, device ID, IP, limiter gagal-terbuka, HMAC, base64url |
| `schema.test.ts` | Constraint dan indeks di `migrations/0001_init.sql` |
| `pin-rotation.test.ts` | `ensureDailyPin` (idempoten, balapan, cron terlambat, kegagalan), `housekeeping`, `runScheduled` |
| `emergency-rotation.test.ts` | `emergencyRotate` (sequence, atomik, CONFLICT), lockout scope `emergency`, log audit |
| `lifecycle.test.ts` | Rangkaian beberapa hari: otomatis, darurat, hari berikutnya, cron terlewat |
| `pin-current.test.ts` | `GET /api/v1/pin/current`: verifier, API key, device ID, rate limit, PIN kedaluwarsa tidak disajikan |
| `admin-auth.test.ts` | Login, sesi (cookie bertanda tangan), logout, CSRF, nonce, lockout, origin, CORS, batas laju admin |
| `admin-data.test.ts` | `status`, `pin`, `history` |
| `admin-emergency.test.ts` | `POST /admin/emergency-rotate`: nonce, token, lockout, 409, kegagalan sistem |
| `no-pin-leak.test.ts` | PIN tidak muncul di respons publik, console, maupun kolom D1 selain yang terenkripsi/hash |
| `router.test.ts` | Routing, 404 generik, header keamanan, 500 generik, `scheduled()` |

## Konvensi

- Setiap tes dimulai dari database kosong (`test/setup.ts` memanggil `resetDb()`); berkas tes berjalan berurutan
  (`fileParallelism: false`) karena memakai satu D1.
- Layanan yang menerima `now: Date` diuji dengan waktu eksplisit (tanpa fake timer). Route yang memakai `Date.now()`
  diuji dengan data relatif terhadap waktu sekarang (`nowSec()`).
- Kegagalan disimulasikan dengan double di `helpers.ts`: `brokenDb()` (semua query gagal), `failingBatchDb()` (hanya `batch()` gagal),
  `racingDb()` (proses lain menyela sebelum `batch()`), `fakeLimiter()` dan `throwingLimiter`.
- Pesan error palsu selalu memuat kata `boom` agar tes bisa memastikan tidak bocor ke respons.
- Test vector PBKDF2 dihitung dengan Python `hashlib.pbkdf2_hmac` (bukan dari kode server) dan sama dengan acuan implementasi aplikasi.

## Belum tercakup

- `public/_headers` (CSP dashboard) dan perilaku dashboard di browser: uji manual.
- Rate limiting binding Cloudflare yang sungguhan (hanya double): verifikasi di Tahap 12.
- Cron Trigger sungguhan dan D1 remote: verifikasi di Tahap 12.
- Kode Kotlin di `INTEGRATION_GUIDE.md`: diuji di repo aplikasi.
