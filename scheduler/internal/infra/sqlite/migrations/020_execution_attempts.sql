-- +goose Up
-- One row for each execution of a job. attempt_id is immutable: a daemon that takes a running
-- step over goes on with the row that is there. Times are milliseconds since the Unix epoch
-- (UTC); NULL is not known. Phases, memory, vCPUs and device classes: NULL is not known too.
CREATE TABLE execution_attempts (
  seq             INTEGER PRIMARY KEY AUTOINCREMENT,
  attempt_id      TEXT NOT NULL UNIQUE,
  job_id          TEXT NOT NULL,
  attempt         INTEGER NOT NULL,
  retry_of        TEXT NOT NULL DEFAULT '',
  role            TEXT NOT NULL,
  head_job_id     TEXT NOT NULL DEFAULT '',
  member          TEXT NOT NULL DEFAULT '',
  member_job_id   TEXT NOT NULL DEFAULT '',
  node_id         TEXT NOT NULL,
  state           TEXT NOT NULL,
  started_ms      INTEGER,
  finished_ms     INTEGER,
  evidence        TEXT NOT NULL,
  evidence_reason TEXT NOT NULL DEFAULT '',
  memory_mib      INTEGER,
  vcpus           REAL,
  device_classes  TEXT,
  phases          TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX execution_attempts_job ON execution_attempts (job_id, seq);
-- a job has at most one execution that has not ended
CREATE UNIQUE INDEX execution_attempts_running ON execution_attempts (job_id) WHERE state = 'running';

-- +goose Down
DROP TABLE execution_attempts;
