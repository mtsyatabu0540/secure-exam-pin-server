# DATABASE_SCHEMA — Cloudflare D1

Migrasi: `migrations/0001_init.sql`. Waktu disimpan sebagai **epoch detik UTC (INTEGER)**;
konversi ke WIB dilakukan di lapisan aplikasi. Prepared statements wajib untuk semua query.

## pin_settings
Satu baris per PIN. Baris berstatus `active` adalah PIN yang sedang berlaku.

| Kolom | Keterangan |
|---|---|
| id | PK autoincrement; dipakai juga sebagai `pin_version` |
| period_key | Tanggal WIB `YYYY-MM-DD` |
| sequence | 0 = otomatis; 1, 2, ... = pergantian darurat pada tanggal yang sama |
| pin_encrypted | Ciphertext AES-256-GCM (kunci `PIN_ENC_KEY` di Secrets) untuk ditampilkan ke admin |
| pin_hash, salt, iterations | Verifier PBKDF2 yang dikirim ke aplikasi (bukan PIN polos) |
| issued_at, expires_at | Epoch detik UTC; `expires_at > issued_at` |
| rotation_type | `auto` atau `emergency` |
| status | `active`, `superseded`, `expired` |
| superseded_at | Wajib terisi bila status `superseded` |
| created_at | Default `unixepoch()` |

Batasan penting:
- `UNIQUE (period_key, sequence)`: cron berjalan dua kali tidak bisa membuat PIN ganda.
- Indeks unik parsial `status = 'active'`: tidak mungkin ada dua PIN aktif.
- `auto` harus `sequence = 0`; `emergency` harus `sequence >= 1`.
- `iterations >= 100000`. Sepengetahuan saya Workers membatasi PBKDF2 sampai 100.000
  iterasi, jadi nilai yang dipakai tepat 100.000 (diverifikasi saat Tahap 5).

## pin_rotation_logs
Audit pergantian: `rotation_type`, `created_at`, `admin_identifier` (maks 64 karakter, NULL untuk
otomatis), `status` (`success`/`failed`/`skipped`), `description` (maks 500 karakter),
`pin_setting_id` (FK, `ON DELETE SET NULL`). **Tidak pernah berisi PIN.**

## admin_nonces
Nonce sekali pakai untuk anti-replay. Yang disimpan adalah hash nonce (`nonce_hash`), bukan nonce asli.
Pemakaian atomik: `UPDATE ... SET used_at = ? WHERE nonce_hash = ? AND used_at IS NULL AND expires_at > ?`
lalu cek jumlah baris yang berubah.

## auth_attempts
Percobaan autentikasi (`scope`: `admin_login`/`emergency`), `key_hash` (hash IP, bukan IP asli),
`attempted_at`, `success` (0/1). Lockout dihitung dari jumlah kegagalan terbaru.

## Aturan untuk lapisan layanan (Tahap 5 dan 9)
1. **Rotasi otomatis**: sisipkan `(period_key, 0)` hanya bila belum ada baris dengan `period_key` itu
   sama sekali. Ini mencegah cron yang terlambat menimpa PIN darurat yang sudah dibuat di tanggal yang sama.
2. **Rotasi darurat**: dalam satu `db.batch()` jalankan (a) tandai PIN aktif menjadi `superseded` dan
   (b) sisipkan baris baru dengan `sequence = MAX(sequence) + 1` untuk `period_key` hari itu.
3. **Kedaluwarsa**: API tidak pernah menyajikan PIN yang `expires_at`-nya sudah lewat, walaupun
   statusnya masih `active`. Cron menandainya `expired`.
4. **Pembersihan**: baris `admin_nonces` dan `auth_attempts` yang lama dihapus berkala (cron).

## Perintah (PowerShell, di folder repo)
```
npx wrangler login
npx wrangler d1 create secure-exam-pin-db
# salin database_id hasilnya ke wrangler.toml
npx wrangler d1 migrations apply DB --local
npx wrangler d1 migrations apply DB --remote
```

## Uji manual (lokal)
Nilai di bawah adalah data uji palsu, bukan PIN sungguhan.
```
npx wrangler d1 execute DB --local --command "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
npx wrangler d1 execute DB --local --command "INSERT INTO pin_settings (period_key,sequence,pin_encrypted,pin_hash,salt,iterations,issued_at,expires_at,rotation_type,status) VALUES ('2099-01-01',0,'x','x','x',100000,1000,2000,'auto','active')"
```
Dua perintah berikut harus **gagal**:
```
npx wrangler d1 execute DB --local --command "INSERT INTO pin_settings (period_key,sequence,pin_encrypted,pin_hash,salt,iterations,issued_at,expires_at,rotation_type,status) VALUES ('2099-01-01',1,'x','x','x',100000,1000,2000,'emergency','active')"
npx wrangler d1 execute DB --local --command "INSERT INTO pin_settings (period_key,sequence,pin_encrypted,pin_hash,salt,iterations,issued_at,expires_at,rotation_type,status) VALUES ('2099-01-02',0,'x','x','x',100000,2000,2000,'auto','superseded')"
```
Pertama gagal karena sudah ada PIN aktif; kedua karena `expires_at` tidak lebih besar dari `issued_at`.
Bersihkan data uji:
```
npx wrangler d1 execute DB --local --command "DELETE FROM pin_settings WHERE period_key LIKE '2099-%'"
```
