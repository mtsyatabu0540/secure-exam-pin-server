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

## Prasyarat
- Node.js LTS (v20 atau lebih baru) dan npm

## Menjalankan lokal
```
npm install
npm run typecheck
npm run dev
```
Lalu buka http://localhost:8787/api/v1/health (cek server)
dan http://localhost:8787/admin/ (dashboard administrator).

## Status
Lihat `PROJECT_CONTEXT.md` untuk progres tahap dan keputusan desain.
Dokumen lengkap ada di folder `docs/` (diisi bertahap).
