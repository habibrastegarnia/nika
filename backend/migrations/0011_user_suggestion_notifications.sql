CREATE TABLE IF NOT EXISTS user_suggestion_notifications (
 id TEXT PRIMARY KEY,
 building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
 recipient_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
 topic_id TEXT NOT NULL REFERENCES user_suggestions(id) ON DELETE CASCADE,
 comment_id TEXT REFERENCES user_suggestion_comments(id) ON DELETE CASCADE,
 event_type TEXT NOT NULL CHECK(event_type IN ('comment','closed')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 read_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_user_suggestion_notifications_recipient
 ON user_suggestion_notifications(recipient_id,read_at,created_at DESC);
