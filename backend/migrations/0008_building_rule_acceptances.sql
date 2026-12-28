CREATE TABLE IF NOT EXISTS building_rules (
 id TEXT PRIMARY KEY,
 building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
 version INTEGER NOT NULL CHECK(version > 0),
 title TEXT NOT NULL,
 body TEXT NOT NULL,
 is_active INTEGER NOT NULL DEFAULT 1 CHECK(is_active IN (0,1)),
 is_enforced INTEGER NOT NULL DEFAULT 0 CHECK(is_enforced IN (0,1)),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(building_id,version)
);
CREATE INDEX IF NOT EXISTS idx_building_rules_active ON building_rules(building_id,is_active,version);
CREATE TABLE IF NOT EXISTS building_rule_acceptances (
 id TEXT PRIMARY KEY,
 building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
 rule_id TEXT NOT NULL REFERENCES building_rules(id),
 rule_version INTEGER NOT NULL,
 user_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
 full_name_snapshot TEXT NOT NULL,
 accepted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 ip_address TEXT,
 user_agent TEXT,
 device_type TEXT,
 device_model TEXT,
 os_name TEXT,
 os_version TEXT,
 installation_id TEXT,
 UNIQUE(user_id,rule_id)
);
CREATE INDEX IF NOT EXISTS idx_rule_acceptances_building ON building_rule_acceptances(building_id,accepted_at);
INSERT INTO building_rules (id,building_id,version,title,body,is_active,is_enforced)
SELECT lower(hex(randomblob(16))),id,1,'قوانین و مقررات اولیه ساختمان',
'تمامی مالکان، ساکنان و استفاده‌کنندگان از واحدهای ساختمان موظف‌اند قوانین و مقررات ساختمان و کلیه مصوبات هیأت‌مدیره را رعایت کنند. این تعهد در تمام مدت مالکیت یا سکونت و ارتباط با ساختمان لازم‌الرعایه است.',
1,0
FROM buildings
WHERE NOT EXISTS (SELECT 1 FROM building_rules r WHERE r.building_id=buildings.id);
