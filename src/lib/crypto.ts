// Pembuatan PIN (CSPRNG), enkripsi AES-256-GCM, dan hash PBKDF2.
// PIN asli tidak boleh di-log di mana pun.

const PIN_LENGTH = 6;
const PIN_SPACE = 1_000_000;
const UINT32_RANGE = 0x1_0000_0000;
// Batas rejection sampling agar distribusi 000000-999999 merata (tanpa modulo bias).
const REJECTION_LIMIT = UINT32_RANGE - (UINT32_RANGE % PIN_SPACE);

/** Workers membatasi PBKDF2 sampai 100.000 iterasi. */
export const PBKDF2_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const ENC_VERSION = "v1";

// ---------- base64 ----------
export function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!);
  return btoa(s);
}

export function base64ToBytes(b64: string) {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

// ---------- pembuatan PIN ----------
function randomUint32(): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0]!;
}

/** PIN lemah: terlalu sedikit digit unik, urutan 4+, blok berulang, atau palindrom. */
export function isWeakPin(pin: string): boolean {
  const d = pin.split("").map(Number);
  if (new Set(d).size < 4) return true;

  let asc = 1;
  let desc = 1;
  for (let i = 1; i < d.length; i++) {
    asc = d[i]! - d[i - 1]! === 1 ? asc + 1 : 1;
    desc = d[i]! - d[i - 1]! === -1 ? desc + 1 : 1;
    if (asc >= 4 || desc >= 4) return true;
  }

  if (pin.slice(0, 3) === pin.slice(3)) return true; // 123123
  if (pin.slice(0, 2).repeat(3) === pin) return true; // 121212
  if (pin === pin.split("").reverse().join("")) return true; // 123321
  return false;
}

/** PIN 6 digit acak (CSPRNG), tanpa modulo bias, menolak pola mudah ditebak. */
export function generatePin(): string {
  for (let attempt = 0; attempt < 1000; attempt++) {
    const v = randomUint32();
    if (v >= REJECTION_LIMIT) continue;
    const pin = String(v % PIN_SPACE).padStart(PIN_LENGTH, "0");
    if (!isWeakPin(pin)) return pin;
  }
  throw new Error("PIN_GENERATION_FAILED");
}

// ---------- AES-256-GCM ----------
function decodeKey(keyB64: string) {
  try {
    return base64ToBytes((keyB64 ?? "").trim());
  } catch {
    throw new Error("PIN_ENC_KEY_INVALID");
  }
}

async function importAesKey(keyB64: string, usage: "encrypt" | "decrypt") {
  const raw = decodeKey(keyB64);
  if (raw.length !== 32) throw new Error("PIN_ENC_KEY_INVALID");
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, [usage]);
}

/**
 * Enkripsi PIN. `aad` mengikat ciphertext ke baris tertentu (mis. "2026-12-04:0")
 * sehingga ciphertext tidak bisa dipindahkan ke baris lain.
 * Format: "v1." + base64(iv || ciphertext+tag)
 */
export async function encryptPin(pin: string, keyB64: string, aad: string): Promise<string> {
  const key = await importAesKey(keyB64, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) },
      key,
      new TextEncoder().encode(pin),
    ),
  );
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return `${ENC_VERSION}.${bytesToBase64(out)}`;
}

export async function decryptPin(token: string, keyB64: string, aad: string): Promise<string> {
  const [version, payload] = token.split(".");
  if (version !== ENC_VERSION || !payload) throw new Error("PIN_CIPHERTEXT_INVALID");
  const data = base64ToBytes(payload);
  if (data.length <= IV_BYTES) throw new Error("PIN_CIPHERTEXT_INVALID");
  const key = await importAesKey(keyB64, "decrypt");
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: data.slice(0, IV_BYTES), additionalData: new TextEncoder().encode(aad) },
    key,
    data.slice(IV_BYTES),
  );
  return new TextDecoder().decode(plain);
}

// ---------- PBKDF2-SHA256 ----------
export async function hashPin(pin: string, salt: BufferSource, iterations = PBKDF2_ITERATIONS): Promise<string> {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(pin), "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, material, 256);
  return bytesToBase64(new Uint8Array(bits));
}

export interface PinRecordMaterial {
  pin_encrypted: string;
  pin_hash: string;
  salt: string;
  iterations: number;
}

/** Bentuk yang disimpan ke D1 untuk satu PIN. */
export async function buildPinRecord(pin: string, encKeyB64: string, aad: string): Promise<PinRecordMaterial> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  return {
    pin_encrypted: await encryptPin(pin, encKeyB64, aad),
    pin_hash: await hashPin(pin, salt, PBKDF2_ITERATIONS),
    salt: bytesToBase64(salt),
    iterations: PBKDF2_ITERATIONS,
  };
}
