CREATE TABLE IF NOT EXISTS emergency_contacts (
 id TEXT PRIMARY KEY,
 building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
 title TEXT NOT NULL CHECK(length(title) BETWEEN 2 AND 100),
 full_name TEXT NOT NULL CHECK(length(full_name) BETWEEN 2 AND 120),
 phone TEXT NOT NULL CHECK(length(phone) BETWEEN 5 AND 30),
 sort_order INTEGER NOT NULL DEFAULT 0,
 created_by TEXT NOT NULL REFERENCES building_users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_emergency_contacts_building_order
 ON emergency_contacts(building_id,sort_order,title);
