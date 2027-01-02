-- +goose Up
-- The head's per-generation attempt history across all members (isolated storage only).
CREATE TABLE isolated_head_history (
  head_job        TEXT COLLATE "C" NOT NULL,
  head_generation BIGINT NOT NULL,
  attempt         BIGINT NOT NULL,
  member          TEXT COLLATE "C" NOT NULL,
  entry_json      TEXT COLLATE "C" NOT NULL,
  updated_at      TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (head_job, head_generation, attempt)
);

-- +goose Down
DROP TABLE isolated_head_history;
