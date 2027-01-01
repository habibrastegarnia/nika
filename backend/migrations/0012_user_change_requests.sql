CREATE TABLE IF NOT EXISTS user_change_requests (
  id TEXT PRIMARY KEY,
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
  change_type TEXT NOT NULL CHECK(change_type IN ('phone','unit_number','relation_type')),
  entity_id TEXT,
  old_value TEXT NOT NULL,
  new_value TEXT NOT NULL,
  reason TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
  reviewed_by TEXT,
  reviewed_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_user_change_requests_user ON user_change_requests(building_id,user_id,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_change_requests_status ON user_change_requests(building_id,status,created_at DESC);
