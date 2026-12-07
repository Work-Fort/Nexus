-- +goose Up
CREATE TABLE jobs (
  id               TEXT PRIMARY KEY,
  owner            TEXT NOT NULL,
  priority         INTEGER NOT NULL DEFAULT 0,
  position         INTEGER NOT NULL DEFAULT 0,
  attempt          INTEGER NOT NULL DEFAULT 1,
  retry_of         TEXT NOT NULL DEFAULT '',
  state            INTEGER NOT NULL DEFAULT 0,
  server_key       TEXT NOT NULL,
  error            TEXT NOT NULL DEFAULT '',
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  submitted_at     INTEGER NOT NULL,
  started_at       INTEGER,
  finished_at      INTEGER,
  spec             TEXT NOT NULL,
  run              TEXT NOT NULL DEFAULT '{}'
);
-- "next job" is one ordered query over this index
CREATE INDEX jobs_queue ON jobs (state, priority DESC, position, submitted_at);
CREATE INDEX jobs_retry_of ON jobs (retry_of);
CREATE INDEX jobs_owner ON jobs (owner);

CREATE TABLE spans (
  job_id     TEXT NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
  step       TEXT NOT NULL,
  name       TEXT NOT NULL,
  data       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (job_id, step, name)
);

CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- +goose Down
DROP TABLE settings;
DROP TABLE spans;
DROP TABLE jobs;
