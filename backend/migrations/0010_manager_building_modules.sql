CREATE TABLE IF NOT EXISTS building_rule_documents (
 id TEXT PRIMARY KEY, building_id TEXT NOT NULL, title TEXT NOT NULL, doc_type TEXT NOT NULL CHECK(doc_type IN ('rule','regulation','instruction')),
 body TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published')),
 created_by TEXT NOT NULL, published_at TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_building_rule_documents_building ON building_rule_documents(building_id,status,created_at);
CREATE TABLE IF NOT EXISTS building_issues (
 id TEXT PRIMARY KEY, building_id TEXT NOT NULL, reporter_id TEXT NOT NULL, title TEXT NOT NULL, location TEXT, description TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','reviewing','resolved')), manager_note TEXT, resolved_at TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_building_issues_building ON building_issues(building_id,status,created_at);
CREATE TABLE IF NOT EXISTS lost_found_items (
 id TEXT PRIMARY KEY, building_id TEXT NOT NULL, reporter_id TEXT NOT NULL, item_type TEXT NOT NULL CHECK(item_type IN ('lost','found')),
 title TEXT NOT NULL, location TEXT, event_date TEXT, description TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','claimed','closed')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_lost_found_items_building ON lost_found_items(building_id,status,created_at);

-- Separate additive tables for the three manager modules; existing building data remains unchanged.
