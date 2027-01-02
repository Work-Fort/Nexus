-- +goose Up
-- How a cloud step that was started stands: what a broker without a disk keeps in place of the
-- step's status file.
CREATE TABLE cloud_step_runs (
  job_id           TEXT COLLATE "C" NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
  step             TEXT COLLATE "C" NOT NULL,
  unit             TEXT COLLATE "C" NOT NULL, -- the provider task and the step's place in it
  status           TEXT COLLATE "C" NOT NULL DEFAULT '', -- the step's result as JSON, '' while it runs
  leadership_epoch BIGINT NOT NULL,
  started_ms       BIGINT NOT NULL,
  updated_ms       BIGINT NOT NULL,
  PRIMARY KEY (job_id, step)
);

-- The logs with bytes that are not in object storage yet: their sum is bounded.
CREATE INDEX cloud_step_logs_backlog ON cloud_step_logs (updated_ms) INCLUDE (bytes, segment_end) WHERE bytes > segment_end;

-- +goose Down
DROP INDEX cloud_step_logs_backlog;
DROP TABLE cloud_step_runs;
