// Memeriksa bahwa PIN yang tampil di dashboard cocok dengan verifier yang disajikan ke aplikasi siswa.
// Mengambil verifier sendiri (tidak perlu menyalin salt/hash), jadi tidak ada risiko salin-tempel salah.
//
// PowerShell:
//   $env:SERVER_URL = "https://secure-exam-pin-server.mtsyatabu.workers.dev"
//   $env:APP_KEY = Read-Host "APP_API_KEY"
//   $env:PIN = Read-Host "PIN dari dashboard"
//   node scripts/verify-pin.mjs
//   Remove-Item Env:APP_KEY, Env:PIN
//
// Skrip ini tidak mencetak PIN maupun kunci. Perlu Node 18+ (fetch bawaan).
import { pbkdf2Sync, timingSafeEqual } from "node:crypto";

const { SERVER_URL, APP_KEY, PIN } = process.env;

function fail(message) {
  console.error(`GAGAL: ${message}`);
  process.exit(1);
}

if (!SERVER_URL || !APP_KEY || PIN === undefined) {
  fail("Atur SERVER_URL, APP_KEY, dan PIN (lihat komentar di bagian atas berkas).");
}
if (!/^\d{6}$/.test(PIN)) {
  fail(`PIN harus tepat 6 digit angka tanpa spasi (panjang yang terbaca: ${PIN.length} karakter).`);
}

const res = await fetch(`${SERVER_URL.replace(/\/+$/, "")}/api/v1/pin/current`, {
  headers: { "X-App-Key": APP_KEY, "X-Device-Id": "verify-pin-script-0001" },
  cache: "no-store",
});
const body = await res.json().catch(() => null);
if (!res.ok || !body || !body.verifier) {
  const code = body && body.error ? body.error.code : "tidak diketahui";
  fail(`server menjawab HTTP ${res.status} (kode: ${code}).`);
}

const v = body.verifier;
if (v.algorithm !== "PBKDF2-HMAC-SHA256") fail(`algoritma tak dikenal: ${v.algorithm}`);

const expected = Buffer.from(v.hash, "base64");
const actual = pbkdf2Sync(PIN, Buffer.from(v.salt, "base64"), v.iterations, expected.length, "sha256");
const match = actual.length === expected.length && timingSafeEqual(actual, expected);

console.log(`pin_version : ${body.pin_version}`);
console.log(`iterasi     : ${v.iterations}`);
console.log(`berlaku s/d : ${body.expires_at}`);
console.log(match ? "HASIL       : COCOK (PIN dashboard = verifier siswa)" : "HASIL       : TIDAK COCOK");
process.exit(match ? 0 : 2);
