-- Migrasi 0001: skema awal Secure Exam PIN Server (Cloudflare D1 / SQLite)
-- Waktu disimpan sebagai epoch detik UTC (INTEGER). Konversi ke WIB dilakukan di aplikasi.
-- PIN asli TIDAK disimpan polos: hanya ciphertext (AES-256-GCM) dan hash PBKDF2.

-- ---------------------------------------------------------------
-- pin_settings: satu baris per PIN (riwayat sekaligus PIN aktif)
-- ---------------------------------------------------------------
CREATE TABLE pin_settings (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,   -- dipakai juga sebagai pin_version
  period_key     TEXT    NOT NULL CHECK (length(period_key) = 10),  -- tanggal WIB: YYYY-MM-DD
  sequence       INTEGER NOT NULL DEFAULT 0 CHECK (sequence >= 0), -- 0 = otomatis, 1.. = darurat
  pin_encrypted  TEXT    NOT NULL CHECK (length(pin_encrypted) > 0), -- iv+ciphertext AES-GCM (base64)
  pin_hash       TEXT    NOT NULL CHECK (length(pin_hash) > 0),      -- hash PBKDF2
  salt           TEXT    NOT NULL CHECK (length(salt) > 0),
  iterations     INTEGER NOT NULL CHECK (iterations >= 100000),
  issued_at      INTEGER NOT NULL,                    -- epoch detik UTC
  expires_at     INTEGER NOT NULL,                    -- epoch detik UTC
  rotation_type  TEXT    NOT NULL CHECK (rotation_type IN ('auto', 'emergency')),
  status         TEXT    NOT NULL CHECK (status IN ('active', 'superseded', 'expired')),
  superseded_at  INTEGER,
  created_at     INTEGER NOT NULL DEFAULT (unixepoch()),
  CHECK (expires_at > issued_at),
  CHECK ((rotation_type = 'auto' AND sequence = 0)
      OR (rotation_type = 'emergency' AND sequence >= 1)),
  CHECK (status <> 'superseded' OR superseded_at IS NOT NULL),
  UNIQUE (period_key, sequence)                       -- cron ganda tidak membuat PIN ganda
);

-- Paling banyak SATU baris berstatus active pada satu waktu.
CREATE UNIQUE INDEX idx_pin_settings_one_active
  ON pin_settings (status) WHERE status = 'active';

-- Riwayat terbaru dan pencarian berdasarkan masa berlaku.
CREATE INDEX idx_pin_settings_issued_at ON pin_settings (issued_at DESC);

-- ---------------------------------------------------------------
-- pin_rotation_logs: audit pergantian PIN (TANPA PIN)
-- ---------------------------------------------------------------
CREATE TABLE pin_rotation_logs (
  id               INTEGER PRIMARY KEY AUTOINCREMENT,
  rotation_type    TEXT    NOT NULL CHECK (rotation_type IN ('auto', 'emergency')),
  created_at       INTEGER NOT NULL DEFAULT (unixepoch()),
  admin_identifier TEXT CHECK (admin_identifier IS NULL OR length(admin_identifier) <= 64),
  status           TEXT    NOT NULL CHECK (status IN ('success', 'failed', 'skipped')),
  description      TEXT CHECK (description IS NULL OR length(description) <= 500),
  pin_setting_id   INTEGER REFERENCES pin_settings (id) ON DELETE SET NULL
);

CREATE INDEX idx_rotation_logs_created_at ON pin_rotation_logs (created_at DESC);

-- ---------------------------------------------------------------
-- admin_nonces: nonce sekali pakai (anti-replay endpoint admin)
-- ---------------------------------------------------------------
CREATE TABLE admin_nonces (
  nonce_hash TEXT    PRIMARY KEY CHECK (length(nonce_hash) > 0),  -- hash nonce, bukan nonce asli
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  expires_at INTEGER NOT NULL,
  used_at    INTEGER,
  CHECK (expires_at > created_at)
);

CREATE INDEX idx_admin_nonces_expires_at ON admin_nonces (expires_at);

-- ---------------------------------------------------------------
-- auth_attempts: percobaan autentikasi admin (anti brute force)
-- ---------------------------------------------------------------
CREATE TABLE auth_attempts (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  scope        TEXT    NOT NULL CHECK (scope IN ('admin_login', 'emergency')),
  key_hash     TEXT    NOT NULL CHECK (length(key_hash) > 0),  -- hash IP/identitas, bukan IP asli
  attempted_at INTEGER NOT NULL DEFAULT (unixepoch()),
  success      INTEGER NOT NULL CHECK (success IN (0, 1))
);

CREATE INDEX idx_auth_attempts_lookup
  ON auth_attempts (scope, key_hash, attempted_at DESC);
