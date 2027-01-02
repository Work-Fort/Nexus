-- +goose Up
-- Cloud steps: what a broker without a disk of its own must find again after a restart.
-- leadership_epoch is the epoch of the leader that wrote the row last. Times are milliseconds
-- since the Unix epoch (UTC).

-- The intent to start a provider task, written before the provider is asked. task_key is made
-- from job, step and attempt, so a leader that does not know whether the provider got the
-- request asks for that key instead of starting a second task.
CREATE TABLE cloud_dispatch_intents (
  task_key         TEXT COLLATE "C" PRIMARY KEY,
  job_id           TEXT COLLATE "C" NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
  step             TEXT COLLATE "C" NOT NULL,
  attempt          BIGINT NOT NULL CHECK (attempt > 0),
  provider         TEXT COLLATE "C" NOT NULL,
  spec_digest      TEXT COLLATE "C" NOT NULL,
  state            TEXT COLLATE "C" NOT NULL CHECK (state IN ('intended', 'submitted', 'ended')),
  task_ref         TEXT COLLATE "C" NOT NULL DEFAULT '', -- the provider's own id of the task
  outcome          TEXT COLLATE "C" NOT NULL DEFAULT '',
  leadership_epoch BIGINT NOT NULL,
  created_ms       BIGINT NOT NULL,
  updated_ms       BIGINT NOT NULL,
  UNIQUE (job_id, step, attempt)
);
CREATE INDEX cloud_dispatch_open ON cloud_dispatch_intents (created_ms, task_key) WHERE state <> 'ended';

-- A step's log: how far the provider's log was read (cursor and the marker filter's state)
-- and how much of it is stored. Offsets count the bytes of the step's log from 0. The bytes
-- before segment_end are in segments, the ones from there on in chunks.
CREATE TABLE cloud_step_logs (
  job_id           TEXT COLLATE "C" NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
  step             TEXT COLLATE "C" NOT NULL,
  cursor           TEXT COLLATE "C" NOT NULL DEFAULT '',
  read_bytes       BIGINT NOT NULL DEFAULT 0,
  in_step          BOOLEAN NOT NULL DEFAULT false,
  ended            BOOLEAN NOT NULL DEFAULT false,
  in_trailing      BOOLEAN NOT NULL DEFAULT false,
  saw_marker       BOOLEAN NOT NULL DEFAULT false,
  partial          BYTEA NOT NULL DEFAULT '',
  next_seq         BIGINT NOT NULL DEFAULT 0,
  bytes            BIGINT NOT NULL DEFAULT 0,
  segment_end      BIGINT NOT NULL DEFAULT 0,
  leadership_epoch BIGINT NOT NULL,
  updated_ms       BIGINT NOT NULL,
  PRIMARY KEY (job_id, step),
  CHECK (segment_end <= bytes)
);

-- The log bytes of all steps of a job.
CREATE TABLE cloud_job_logs (
  job_id TEXT COLLATE "C" PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
  bytes  BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE cloud_step_log_chunks (
  job_id       TEXT COLLATE "C" NOT NULL,
  step         TEXT COLLATE "C" NOT NULL,
  seq          BIGINT NOT NULL,
  start_offset BIGINT NOT NULL,
  end_offset   BIGINT NOT NULL,
  data         BYTEA NOT NULL,
  created_ms   BIGINT NOT NULL,
  PRIMARY KEY (job_id, step, seq),
  FOREIGN KEY (job_id, step) REFERENCES cloud_step_logs (job_id, step) ON DELETE CASCADE,
  CHECK (end_offset = start_offset + octet_length(data))
);

-- Immutable pieces of a step's log in object storage, without gaps from offset 0.
CREATE TABLE cloud_step_log_segments (
  job_id           TEXT COLLATE "C" NOT NULL,
  step             TEXT COLLATE "C" NOT NULL,
  start_offset     BIGINT NOT NULL,
  end_offset       BIGINT NOT NULL,
  object_key       TEXT COLLATE "C" NOT NULL,
  sha256           TEXT COLLATE "C" NOT NULL, -- of the log bytes, not of a compressed object
  leadership_epoch BIGINT NOT NULL,
  created_ms       BIGINT NOT NULL,
  PRIMARY KEY (job_id, step, start_offset),
  FOREIGN KEY (job_id, step) REFERENCES cloud_step_logs (job_id, step) ON DELETE CASCADE,
  CHECK (end_offset > start_offset)
);

-- Where a step's outputs and span files are in object storage. Rows never change.
CREATE TABLE cloud_step_objects (
  job_id           TEXT COLLATE "C" NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
  step             TEXT COLLATE "C" NOT NULL,
  kind             TEXT COLLATE "C" NOT NULL CHECK (kind IN ('output', 'span')),
  name             TEXT COLLATE "C" NOT NULL,
  object_key       TEXT COLLATE "C" NOT NULL,
  start_offset     BIGINT NOT NULL DEFAULT 0, -- where it starts in the object
  size             BIGINT NOT NULL,
  sha256           TEXT COLLATE "C" NOT NULL,
  leadership_epoch BIGINT NOT NULL,
  created_ms       BIGINT NOT NULL,
  PRIMARY KEY (job_id, step, kind, name)
);

-- +goose Down
DROP TABLE cloud_step_objects;
DROP TABLE cloud_step_log_segments;
DROP TABLE cloud_step_log_chunks;
DROP TABLE cloud_job_logs;
DROP TABLE cloud_step_logs;
DROP TABLE cloud_dispatch_intents;
