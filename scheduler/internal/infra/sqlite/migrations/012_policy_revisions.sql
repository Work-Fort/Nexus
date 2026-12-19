-- +goose Up
-- Immutable runtime authorization policy revisions; the active policy is the newest one.
CREATE TABLE policy_revisions (
  revision   INTEGER PRIMARY KEY AUTOINCREMENT,
  raw_policy TEXT NOT NULL,
  sha256     TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  comment    TEXT NOT NULL,
  created_at TEXT NOT NULL
);

-- +goose Down
DROP TABLE policy_revisions;
