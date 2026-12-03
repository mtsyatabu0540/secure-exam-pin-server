# Secure Exam PIN Server

Server PIN dinamis untuk aplikasi **Secure Exam Browser** (MTs Yatabu).
PIN keluar 6 digit berganti otomatis setiap pukul 00.00 WIB dan dapat diganti
darurat oleh administrator.

- Runtime: Cloudflare Workers
- Database: Cloudflare D1
- Rahasia: Cloudflare Secrets
- Penjadwalan: Cloudflare Cron Triggers (17.00 UTC = 00.00 WIB)

> Repository ini TERPISAH dari repository aplikasi Secure Exam Browser.
> Tidak ada PIN, token, atau kunci di repository ini.

## Status
Lihat `PROJECT_CONTEXT.md` untuk progres tahap dan keputusan desain.

## Dokumentasi
Dokumen lengkap ada di folder `docs/` (diisi bertahap sesuai tahap pengerjaan).
