-- Speed up phone-based sign-in and the user's default-unit lookup.
CREATE INDEX IF NOT EXISTS idx_building_users_phone_login
ON building_users(phone, created_at, id);

CREATE INDEX IF NOT EXISTS idx_user_unit_relations_user_login
ON building_user_unit_relations(building_id, user_id, created_at, id);
