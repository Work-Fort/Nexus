-- +goose Up
CREATE TABLE jobs (
  id               TEXT COLLATE "C" PRIMARY KEY,
  owner            TEXT COLLATE "C" NOT NULL,
  priority         BIGINT NOT NULL DEFAULT 0,
  position         BIGINT NOT NULL DEFAULT 0,
  attempt          BIGINT NOT NULL DEFAULT 1,
  retry_of         TEXT COLLATE "C" NOT NULL DEFAULT '',
  state            BIGINT NOT NULL DEFAULT 0,
  server_key       TEXT COLLATE "C" NOT NULL,
  error            TEXT COLLATE "C" NOT NULL DEFAULT '',
  cancel_requested BIGINT NOT NULL DEFAULT 0,
  submitted_at     BIGINT NOT NULL,
  started_at       BIGINT,
  finished_at      BIGINT,
  spec             TEXT COLLATE "C" NOT NULL,
  run              TEXT COLLATE "C" NOT NULL DEFAULT '{}'
);
-- "next job" is one ordered query over this index
CREATE INDEX jobs_queue ON jobs (state, priority DESC, position, submitted_at);
CREATE INDEX jobs_retry_of ON jobs (retry_of);
CREATE INDEX jobs_owner ON jobs (owner);

CREATE TABLE spans (
  job_id     TEXT COLLATE "C" NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
  step       TEXT COLLATE "C" NOT NULL,
  name       TEXT COLLATE "C" NOT NULL,
  data       TEXT COLLATE "C" NOT NULL,
  created_at BIGINT NOT NULL,
  PRIMARY KEY (job_id, step, name)
);

CREATE TABLE settings (
  key   TEXT COLLATE "C" PRIMARY KEY,
  value TEXT COLLATE "C" NOT NULL
);

-- +goose Down
DROP TABLE settings;
DROP TABLE spans;
DROP TABLE jobs;
