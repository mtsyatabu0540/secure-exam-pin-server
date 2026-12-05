# INTEGRATION_GUIDE — Menghubungkan Secure Exam Browser ke PIN Server

Panduan untuk repo aplikasi `secure-exam-mts-yatabu` (Kotlin, minSdk 23). Isinya kontrak yang harus dipatuhi aplikasi,
kode acuan, dan keputusan yang masih perlu disetujui sebelum tahap integrasi di sisi aplikasi dikerjakan.
Kontrak API lengkap: API_DOCUMENTATION.md. Batas keamanan: SECURITY.md bagian 8.

## 1. Alur ringkas
1. Saat online, aplikasi memanggil `GET /api/v1/pin/current` dan menerima **verifier** (bukan PIN polos).
2. Aplikasi menyimpan verifier beserta waktu sinkronisasi.
3. Saat pengawas mengetik PIN di dialog Keluar Ujian, aplikasi menghitung PBKDF2 dari input dan membandingkannya dengan `hash`.
4. Verifier dipakai (juga saat offline) sampai `expires_at`. Setelah itu tidak boleh dipakai.
5. Pergantian darurat oleh admin mengubah `pin_version`; aplikasi yang online mengambilnya pada sinkronisasi berikutnya.

## 2. Kontrak yang dipakai aplikasi
`GET https://<host-worker>/api/v1/pin/current` dengan header `X-App-Key` dan `X-Device-Id`. Hanya HTTPS.

Bidang respons 200 yang dibaca: `pin_version`, `verifier.{algorithm, salt, iterations, hash, key_length_bytes, encoding}`,
`issued_at_epoch`, `expires_at_epoch`, `server_time_epoch`, `valid_for_seconds`. Bidang `*_at` berformat teks hanya untuk tampilan.

Validasi respons sebelum disimpan (tolak seluruh respons bila ada yang tidak cocok):
- `success == true`, `verifier.algorithm == "PBKDF2-HMAC-SHA256"`, `verifier.encoding == "base64"`, `key_length_bytes == 32`
- `iterations` antara 100000 dan 1000000 (mencegah respons rusak membuat perangkat menghitung terlalu lama)
- `salt` dan `hash` valid base64; `salt` 8-64 byte, `hash` tepat 32 byte
- `issued_at_epoch < expires_at_epoch`, dan `expires_at_epoch > server_time_epoch`

## 3. Verifikasi PIN (semua API 23+ memakai satu jalur kode)
`SecretKeyFactory "PBKDF2WithHmacSHA256"` baru ada mulai API 26. Agar perilaku sama di semua perangkat, pakai satu implementasi
di atas `Mac "HmacSHA256"` (tersedia sejak API 1). Jalankan di `Dispatchers.Default`, jangan di thread utama.
Waktu hitung pada HP lama belum diukur; ukur di perangkat terendah pada Tahap 11 dan beri indikator "memeriksa PIN".

```kotlin
object Pbkdf2Sha256 {
    fun derive(password: ByteArray, salt: ByteArray, iterations: Int, keyLengthBytes: Int): ByteArray {
        require(password.isNotEmpty() && iterations > 0 && keyLengthBytes > 0)
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(password, "HmacSHA256"))
        val hLen = mac.macLength
        val blocks = (keyLengthBytes + hLen - 1) / hLen
        val out = ByteArray(keyLengthBytes)
        for (block in 1..blocks) {
            mac.update(salt)
            mac.update(
                byteArrayOf(
                    (block ushr 24).toByte(), (block ushr 16).toByte(),
                    (block ushr 8).toByte(), block.toByte(),
                ),
            )
            var u = mac.doFinal()
            val t = u.copyOf()
            for (i in 2..iterations) {
                u = mac.doFinal(u)
                for (j in t.indices) t[j] = (t[j].toInt() xor u[j].toInt()).toByte()
            }
            val offset = (block - 1) * hLen
            System.arraycopy(t, 0, out, offset, minOf(hLen, keyLengthBytes - offset))
        }
        return out
    }
}

data class PinVerifier(val salt: String, val iterations: Int, val hash: String, val keyLengthBytes: Int)

fun verifyServerPin(pin: String, v: PinVerifier): Boolean {
    if (!Regex("^[0-9]{6}$").matches(pin)) return false          // jangan hitung untuk input yang bukan 6 digit
    val salt = Base64.decode(v.salt, Base64.NO_WRAP)
    val expected = Base64.decode(v.hash, Base64.NO_WRAP)
    val actual = Pbkdf2Sha256.derive(pin.toByteArray(Charsets.UTF_8), salt, v.iterations, v.keyLengthBytes)
    return MessageDigest.isEqual(actual, expected)                // waktu konstan
}
```

### Test vector (wajib lulus sebagai unit test, sebelum perangkat nyata)
Nilai ini dihitung dengan `hashlib.pbkdf2_hmac` dan dicocokkan dengan padanan algoritma di atas (satu blok dan dua blok):

| Masukan | Nilai |
|---|---|
| PIN (UTF-8) | `482915` |
| salt (16 byte, 01 02 03 ... 10 heksa) | base64 `AQIDBAUGBwgJCgsMDQ4PEA==` |
| iterations | `100000` |
| key_length_bytes | `32` |
| hash yang diharapkan | base64 `8R4Ia68C99qtRtJLOgEhgLgGVo4bDQtiGqHhV/KXwqs=` |

Uji juga bahwa PIN salah (mis. `482916`) menghasilkan `false`. Di perangkat API 26+, hasil `derive` harus sama dengan
`SecretKeyFactory "PBKDF2WithHmacSHA256"` untuk masukan yang sama (uji instrumentasi opsional).

## 4. Penyimpanan di perangkat
Simpan satu verifier (yang terbaru), bukan riwayat:
```kotlin
data class CachedVerifier(
    val pinVersion: Long,
    val verifier: PinVerifier,
    val issuedAtEpoch: Long,
    val expiresAtEpoch: Long,
    val serverEpochAtSync: Long,      // server_time_epoch dari respons
    val elapsedRealtimeAtSync: Long,  // SystemClock.elapsedRealtime() saat respons diterima
)
```
- Verifier bukan rahasia kuat (siapa pun dengan API key bisa memintanya), tetapi tetap simpan di penyimpanan privat aplikasi;
  boleh memakai `PinVault` (Keystore) yang sudah ada agar tidak terbaca mudah.
- **Jangan** menyimpan PIN polos, dan jangan menulis verifier atau PIN ke log.
- Hapus cache saat 401 UNAUTHORIZED dari server (API key tidak berlaku lagi) hanya bila kebijakan aplikasi menghendaki; defaultnya biarkan sampai kedaluwarsa.
- Terima respons baru bila `pin_version >= pinVersion` tersimpan. Bila lebih kecil, abaikan (kecuali setelah D1 dipulihkan dari backup; lihat SECURITY.md bagian 5).

## 5. Waktu dan jam perangkat
Siswa dapat mengubah jam HP. Jangan memakai jam dinding untuk menentukan kedaluwarsa bila ada pilihan lain:
```kotlin
/** Waktu server yang dapat dipercaya (epoch detik), atau null bila tidak bisa ditentukan. */
fun trustedNowEpoch(c: CachedVerifier, nowElapsedMs: Long, nowWallMs: Long): Long? {
    if (nowElapsedMs >= c.elapsedRealtimeAtSync) {
        // Tidak ada reboot sejak sinkronisasi: jam monotonik, tidak terpengaruh perubahan jam HP.
        return c.serverEpochAtSync + (nowElapsedMs - c.elapsedRealtimeAtSync) / 1000
    }
    // Setelah reboot elapsedRealtime mulai dari nol: pakai jam dinding, tetapi tolak bila mundur dari waktu sinkronisasi.
    val wall = nowWallMs / 1000
    return if (wall >= c.serverEpochAtSync) wall else null
}

fun isUsable(c: CachedVerifier, nowElapsedMs: Long, nowWallMs: Long): Boolean {
    val now = trustedNowEpoch(c, nowElapsedMs, nowWallMs) ?: return false
    return now >= c.issuedAtEpoch && now < c.expiresAtEpoch
}
```
Batas yang diketahui: setelah reboot tanpa sinkronisasi, jam dinding yang dimajukan hanya mempercepat kedaluwarsa (tidak merugikan keamanan),
sedangkan jam yang dimundurkan sampai sebelum waktu sinkronisasi ditolak. Jam yang dimundurkan tetapi masih setelah sinkronisasi tetap
berada di dalam masa berlaku verifier yang sama, jadi tidak memberi akses ekstra. Selisih akibat latensi jaringan saat sinkronisasi diabaikan (hitungan detik).

## 6. Jadwal sinkronisasi
- Saat dashboard dibuka dan sebelum ujian dimulai (setelah URL lolos validasi).
- Saat dialog Keluar Ujian dibuka: coba sinkron dengan batas waktu 3 detik. Bila gagal, langsung pakai cache; jangan membuat pengawas menunggu.
- Selama ujian, bila online: tiap 15 menit. Batas server per perangkat 10 permintaan/menit; jangan melebihi.
- Setelah 429: tunggu `Retry-After`. Setelah 401: berhenti mencoba (API key salah; ulang hanya setelah aplikasi diperbarui).
- Gunakan `HttpURLConnection` (tanpa dependency baru): hanya `https`, `instanceFollowRedirects = false`, connect dan read timeout 5 detik,
  baca respons maksimum 16 KB, parse dengan `org.json`. Izin `INTERNET` sudah ada.

## 7. Penanganan error
| Kondisi | Tindakan aplikasi |
|---|---|
| Tidak ada jaringan / timeout | pakai cache bila `isUsable`; jangan tampilkan error ke siswa |
| 400 INVALID_DEVICE_ID | bug aplikasi; buat device ID baru sekali, bila tetap gagal berhenti |
| 401 UNAUTHORIZED | API key salah/dicabut; berhenti, pakai cache, catat di log aplikasi tanpa nilai key |
| 429 RATE_LIMITED | tunggu `Retry-After` (60 detik) |
| 503 PIN_UNAVAILABLE | server belum punya PIN hari ini; coba lagi 1-2 menit kemudian, pakai cache bila masih berlaku |
| 503 SERVICE_UNAVAILABLE, 500 | coba lagi nanti; pakai cache |
| Respons gagal validasi (bagian 2) | abaikan seluruh respons; pakai cache |

## 8. Device ID dan API key
- Device ID: `UUID.randomUUID().toString()` dibuat sekali, disimpan di penyimpanan privat aplikasi (36 karakter, memenuhi `[A-Za-z0-9_-]{16,64}`).
  Tidak terkait IMEI/serial; hapus data aplikasi menghasilkan ID baru, itu wajar. Jangan kirim data lain tentang perangkat.
- API key dan alamat server: properti build (mis. `pinServerBaseUrl`, `pinServerAppKey`) di `~/.gradle/gradle.properties` di luar repo,
  diteruskan ke `BuildConfig`. **Jangan di-commit** (pelajaran dari `defaultPinRecord` yang sempat tercatat di riwayat Git aplikasi).
  Rotasi key: SECURITY.md bagian 4 (masa transisi dengan `APP_API_KEY_PREVIOUS`).
- Anggap API key dapat diekstrak dari APK. Itu risiko yang sudah dicatat; jangan menambah klaim keamanan di antarmuka aplikasi.

## 9. Keputusan yang perlu disetujui sebelum tahap aplikasi
Aplikasi saat ini memakai PIN bawaan berupa hash di APK (`defaultPinRecord`, PBKDF2-SHA1 120000 iterasi) dan PIN kustom per perangkat.
Integrasi server harus menentukan hubungannya. Usulan (belum diputuskan):
1. **Keluar Ujian**: periksa terhadap verifier server lebih dulu. Bila tidak ada verifier yang `isUsable` (belum pernah sinkron, kedaluwarsa), jatuh ke PIN lokal.
   Alasan: jangan sampai pengawas tidak bisa mengakhiri sesi. Konsekuensi: PIN lokal tetap menjadi jalur cadangan yang lebih lemah.
2. **Hapus Riwayat dan Ganti PIN lokal**: tetap memakai PIN lokal (tidak bergantung jaringan).
3. Kebijakan percobaan salah (5 kali lalu jeda), pencatatan `ADMIN_PIN_FAILED` dan `ADMIN_PIN_LOCKED`, dan FLAG_SECURE pada dialog tetap memakai `PinAttemptPolicy` dan `PinPromptDialog` yang ada, apa pun sumber PIN-nya.
4. Satu PIN dianggap benar bila cocok dengan **salah satu** sumber yang sedang berlaku; jangan memberi tahu sumber mana yang cocok atau gagal.
Pilihan lain: hanya server (lebih ketat, tetapi pengawas terkunci bila belum pernah sinkron) atau hanya lokal (status sekarang).

## 10. Daftar uji integrasi (dikerjakan di Tahap 11/aplikasi)
- Unit: test vector bagian 3; PIN salah; input bukan 6 digit; `iterations` di luar batas ditolak; `trustedNowEpoch` (tanpa reboot, setelah reboot, jam mundur); validasi respons.
- Perangkat: API 23-25 (jalur manual) dan API 26+; jam HP dimajukan/dimundurkan saat offline; mode pesawat setelah sinkron; reboot saat offline.
- Server: pergantian darurat saat HP online (PIN baru dipakai setelah sinkron) dan saat offline (PIN lama masih berlaku sampai kedaluwarsa atau sinkron); 429; 401 dengan API key salah.
- Pastikan tidak ada PIN, verifier, API key, atau header di logcat pada build release.

## 11. Yang tidak diubah di sisi server
Server tidak menyimpan perangkat, tidak mencatat siapa yang mengambil verifier, dan tidak dapat mencabut PIN pada perangkat offline.
Perubahan kontrak API setelah dokumen ini harus mengubah API_DOCUMENTATION.md dan bagian 2 panduan ini bersamaan.
