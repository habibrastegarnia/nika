CREATE TABLE IF NOT EXISTS finance_settings (
  building_id TEXT PRIMARY KEY REFERENCES buildings(id) ON DELETE CASCADE,
  settings_json TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS charge_payments (
  id TEXT PRIMARY KEY,
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  unit_id TEXT NOT NULL REFERENCES building_units(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK(role IN ('owner','resident')),
  amount INTEGER NOT NULL CHECK(amount > 0),
  paid_at TEXT NOT NULL,
  bank_trace TEXT NOT NULL,
  image_mime TEXT,
  image_base64 TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  rejection_note TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS charge_payment_allocations (
  id TEXT PRIMARY KEY,
  payment_id TEXT NOT NULL REFERENCES charge_payments(id) ON DELETE CASCADE,
  period_key TEXT NOT NULL,
  period_label TEXT NOT NULL,
  amount INTEGER NOT NULL CHECK(amount > 0),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(payment_id,period_key)
);
CREATE INDEX IF NOT EXISTS idx_charge_payments_building_status ON charge_payments(building_id,status,created_at);
CREATE INDEX IF NOT EXISTS idx_charge_payments_user_unit ON charge_payments(user_id,unit_id,created_at);
CREATE INDEX IF NOT EXISTS idx_charge_allocations_period ON charge_payment_allocations(period_key,payment_id);