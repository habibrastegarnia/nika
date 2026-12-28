CREATE TABLE IF NOT EXISTS user_suggestions (
 id TEXT PRIMARY KEY,
 building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
 author_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
 type TEXT NOT NULL CHECK(type IN ('suggestion','criticism','issue')),
 title TEXT NOT NULL CHECK(length(title) BETWEEN 2 AND 160),
 body TEXT NOT NULL CHECK(length(body) BETWEEN 3 AND 5000),
 visibility TEXT NOT NULL DEFAULT 'public' CHECK(visibility IN ('public','private')),
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','closed')),
 closure_reason TEXT,
 closed_by TEXT REFERENCES building_users(id),
 closed_at TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 CHECK((status='open' AND closure_reason IS NULL AND closed_by IS NULL AND closed_at IS NULL) OR
       (status='closed' AND length(trim(closure_reason)) BETWEEN 2 AND 1000 AND closed_by IS NOT NULL AND closed_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_user_suggestions_building_visibility_status
 ON user_suggestions(building_id,visibility,status,created_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_suggestions_author
 ON user_suggestions(author_id,created_at DESC);
CREATE TABLE IF NOT EXISTS user_suggestion_comments (
 id TEXT PRIMARY KEY,
 topic_id TEXT NOT NULL REFERENCES user_suggestions(id) ON DELETE CASCADE,
 building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
 author_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
 body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 3000),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_user_suggestion_comments_topic
 ON user_suggestion_comments(topic_id,created_at,id);
