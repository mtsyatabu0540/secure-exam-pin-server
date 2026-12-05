// Tipe baris tabel D1. Waktu = epoch detik UTC.

export type RotationType = "auto" | "emergency";
export type PinStatus = "active" | "superseded" | "expired";
export type RotationLogStatus = "success" | "failed" | "skipped";

export interface PinSettingRow {
  id: number; // juga dipakai sebagai pin_version
  period_key: string; // YYYY-MM-DD (WIB)
  sequence: number; // 0 = otomatis, >= 1 = darurat
  pin_encrypted: string;
  pin_hash: string;
  salt: string;
  iterations: number;
  issued_at: number;
  expires_at: number;
  rotation_type: RotationType;
  status: PinStatus;
  superseded_at: number | null;
  created_at: number;
}

export interface PinRotationLogRow {
  id: number;
  rotation_type: RotationType;
  created_at: number;
  admin_identifier: string | null;
  status: RotationLogStatus;
  description: string | null;
  pin_setting_id: number | null;
}

export interface AdminNonceRow {
  nonce_hash: string;
  created_at: number;
  expires_at: number;
  used_at: number | null;
}

export interface AuthAttemptRow {
  id: number;
  scope: "admin_login" | "emergency";
  key_hash: string;
  attempted_at: number;
  success: 0 | 1;
}
