-- +goose Up
-- The head's per-generation attempt history across all members (isolated storage only).
CREATE TABLE isolated_head_history (
  head_job        TEXT NOT NULL,
  head_generation INTEGER NOT NULL,
  attempt         INTEGER NOT NULL,
  member          TEXT NOT NULL,
  entry_json      TEXT NOT NULL,
  updated_at      TEXT NOT NULL,
  PRIMARY KEY (head_job, head_generation, attempt)
);

-- +goose Down
DROP TABLE isolated_head_history;
