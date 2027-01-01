CREATE TABLE IF NOT EXISTS public_posts (
  id TEXT PRIMARY KEY,
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  author_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
  body TEXT NOT NULL CHECK(length(body) BETWEEN 3 AND 5000),
  image_key TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_public_posts_building_created
  ON public_posts(building_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public_post_reactions (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES public_posts(id) ON DELETE CASCADE,
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
  reaction_type TEXT NOT NULL CHECK(reaction_type IN ('like','dislike','happy','sad','thanks')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(post_id,user_id)
);

CREATE INDEX IF NOT EXISTS idx_public_post_reactions_post
  ON public_post_reactions(post_id,reaction_type);

CREATE TABLE IF NOT EXISTS public_post_comments (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES public_posts(id) ON DELETE CASCADE,
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  author_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
  body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 2000),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  deleted_at TEXT,
  deleted_by TEXT REFERENCES building_users(id),
  deletion_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_public_post_comments_post
  ON public_post_comments(post_id,created_at);

CREATE TABLE IF NOT EXISTS public_post_comment_history (
  id TEXT PRIMARY KEY,
  post_id TEXT NOT NULL REFERENCES public_posts(id) ON DELETE CASCADE,
  comment_id TEXT NOT NULL REFERENCES public_post_comments(id) ON DELETE CASCADE,
  building_id TEXT NOT NULL REFERENCES buildings(id) ON DELETE CASCADE,
  actor_id TEXT NOT NULL REFERENCES building_users(id) ON DELETE CASCADE,
  action TEXT NOT NULL CHECK(action IN ('create','edit','delete')),
  old_body TEXT,
  new_body TEXT,
  reason TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_public_post_comment_history_post
  ON public_post_comment_history(post_id,created_at);
