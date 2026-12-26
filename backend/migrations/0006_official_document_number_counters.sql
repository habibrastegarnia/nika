CREATE TABLE IF NOT EXISTS official_document_number_counters (
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  document_type TEXT NOT NULL CHECK (document_type IN ('incoming','contract','report','letter','board')),
  jalali_year INTEGER NOT NULL CHECK (jalali_year BETWEEN 1300 AND 1599),
  last_sequence INTEGER NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (building_id, document_type, jalali_year)
);

INSERT OR IGNORE INTO official_document_number_counters
  (building_id, document_type, jalali_year, last_sequence)
SELECT b.id, t.document_type, 1405, 0
FROM buildings b
CROSS JOIN (
  SELECT 'incoming' AS document_type
  UNION ALL SELECT 'contract'
  UNION ALL SELECT 'report'
  UNION ALL SELECT 'letter'
  UNION ALL SELECT 'board'
) t;