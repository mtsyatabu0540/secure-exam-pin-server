# EMERGENCY_ROTATION — Pergantian PIN Darurat (Tahap 9)

Ringkasan kontrak ada di API_DOCUMENTATION.md; kontrol keamanannya di SECURITY.md bagian 2c. Dokumen ini menyimpan rincian
alur, atomisitas, dan catatan operasional.

## POST /api/v1/admin/emergency-rotate
Membuat PIN baru seketika dan menonaktifkan PIN aktif. PIN baru berlaku sampai 00.00 WIB berikutnya,
sehingga pergantian harian otomatis tetap berjalan normal.

### Syarat
- Cookie sesi admin valid dan header `X-CSRF-Token` (sama seperti POST admin lain).
- `nonce` dari `POST /api/v1/admin/nonce` (sekali pakai, berlaku 60 detik).
- Token administrator diketik ulang di body.

### Body JSON (maks 2 KB)
```json
{ "token": "<ADMIN_TOKEN>", "nonce": "<dari /nonce>", "reason": "PIN diketahui siswa" }
```
`reason` opsional, maks 200 karakter, karakter kontrol diganti spasi; masuk ke kolom keterangan riwayat.

### Respons 200
```json
{
  "success": true,
  "rotation_type": "emergency",
  "pin_version": 15,
  "sequence": 1,
  "issued_at": "2026-12-06T10:15:00+07:00",
  "expires_at": "2026-12-07T00:00:00+07:00",
  "issued_at_epoch": 0,
  "expires_at_epoch": 0,
  "rotated_by": "Pak Budi"
}
```
PIN **tidak** dikembalikan. Admin melihatnya lewat `GET /api/v1/admin/pin` (tombol Tampilkan).

### Kode error
| HTTP | code | Arti |
|---|---|---|
| 400 | INVALID_REQUEST | body/Content-Type tidak valid |
| 400 | NONCE_INVALID | nonce salah, sudah dipakai, atau kedaluwarsa (minta nonce baru) |
| 401 | UNAUTHORIZED | tidak ada sesi / sesi habis |
| 403 | CSRF_INVALID, FORBIDDEN_ORIGIN | CSRF atau origin tidak cocok |
| 403 | TOKEN_INVALID | token administrator salah (sengaja bukan 401 agar tidak disangka sesi habis) |
| 405 | METHOD_NOT_ALLOWED | bukan POST |
| 409 | ROTATION_CONFLICT | ada pergantian lain bersamaan; tidak ada yang berubah |
| 413 | PAYLOAD_TOO_LARGE | body > 2 KB |
| 429 | TOO_MANY_ATTEMPTS / RATE_LIMITED | terkunci (8 token salah per 15 menit per IP, scope `emergency`) atau batas laju admin |
| 500 | INTERNAL_ERROR | konfigurasi (mis. `PIN_ENC_KEY`) bermasalah |
| 503 | SERVICE_UNAVAILABLE | gangguan database |

## Urutan pemeriksaan
1. Sesi + CSRF + origin.
2. Kunci brute force scope `emergency` (hash IP).
3. Nonce dipakai atomik. Tanpa nonce valid token tidak pernah diperiksa, jadi tidak ada cara menebak token lewat endpoint ini.
4. Token administrator (waktu konstan). Salah -> dihitung sebagai percobaan gagal dan dicatat di riwayat (status `skipped`).
5. Rotasi.

## Rotasi atomik
Satu `db.batch()`: PIN aktif -> `superseded`; PIN baru (`rotation_type = emergency`, `sequence` = tertinggi hari itu + 1, AAD enkripsi `period_key:sequence`);
baris audit `success` dengan `admin_identifier`. Tiap statement dijaga "sequence tertinggi pada period_key masih sama dengan yang dibaca",
sehingga dua pergantian bersamaan tidak membuat PIN ganda; yang kalah mendapat 409 dan tidak mengubah apa pun.

## Hubungan dengan cron
- `ensureDailyPin` melihat baris pada `period_key` hari itu sudah ada, jadi cron (termasuk cadangan 15 menit) tidak menimpa PIN darurat.
- Jika cron belum membuat PIN hari itu, pergantian darurat tetap berjalan (sequence 1) dan cron kemudian melewatinya.
- Pada 00.00 WIB berikutnya cron membuat PIN otomatis baru; PIN darurat otomatis kedaluwarsa.

## Catatan operasional
- Perangkat yang offline tetap memakai PIN lama sampai tersambung atau kedaluwarsa (keterbatasan yang diketahui, SECURITY.md bagian 8).
  Aplikasi yang online mengambil PIN baru pada sinkronisasi berikutnya (INTEGRATION_GUIDE.md bagian 6).
- Pergantian darurat sangat dekat 00.00 WIB menghasilkan PIN yang berlaku singkat; itu wajar.
- Setelah mengganti `PIN_ENC_KEY`, jalankan Ganti PIN Darurat agar PIN terenkripsi dengan kunci baru.
- Percobaan gagal/ditolak/gagal sistem tercatat di riwayat (status `skipped`/`failed`), PIN tidak pernah masuk log.
