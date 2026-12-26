CREATE TABLE IF NOT EXISTS official_documents (
  id TEXT PRIMARY KEY,
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  document_type TEXT NOT NULL CHECK (document_type IN ('incoming','contract','report','letter','board')),
  document_number TEXT NOT NULL,
  jalali_year INTEGER NOT NULL CHECK (jalali_year BETWEEN 1300 AND 1599),
  jalali_month INTEGER NOT NULL CHECK (jalali_month BETWEEN 1 AND 12),
  sequence_number INTEGER NOT NULL CHECK (sequence_number BETWEEN 1 AND 9999),
  issue_date TEXT NOT NULL,
  title TEXT NOT NULL CHECK (length(title) BETWEEN 2 AND 200),
  description TEXT,
  created_by TEXT NOT NULL REFERENCES managers(id),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (building_id, document_number),
  UNIQUE (building_id, document_type, jalali_year, sequence_number)
);

CREATE INDEX IF NOT EXISTS idx_official_documents_building_date
  ON official_documents(building_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_official_documents_building_type
  ON official_documents(building_id, document_type, jalali_year);
CREATE INDEX IF NOT EXISTS idx_official_documents_title
  ON official_documents(building_id, title);
