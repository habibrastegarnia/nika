CREATE TABLE IF NOT EXISTS building_user_unit_relations (
 id TEXT PRIMARY KEY,
 building_id TEXT NOT NULL,
 user_id TEXT NOT NULL,
 unit_id TEXT NOT NULL,
 relation_type TEXT NOT NULL CHECK(relation_type IN ('owner','resident')),
 start_date TEXT,
 end_date TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(building_id) REFERENCES buildings(id) ON DELETE CASCADE,
 FOREIGN KEY(user_id) REFERENCES building_users(id) ON DELETE CASCADE,
 FOREIGN KEY(unit_id) REFERENCES building_units(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_user_unit_relations_unit ON building_user_unit_relations(building_id,unit_id);
CREATE INDEX IF NOT EXISTS idx_user_unit_relations_user ON building_user_unit_relations(building_id,user_id);
