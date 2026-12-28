-- +goose Up
-- Isolated jobs live only in these tables, never in jobs or cluster_jobs, so binaries that predate
-- isolated placement can neither see, run, cancel nor requeue them (the downgrade barrier).
CREATE TABLE isolated_jobs (
  id                       TEXT PRIMARY KEY,
  raw_job                  BLOB NOT NULL,
  job_digest               TEXT NOT NULL,
  isolation_json           TEXT NOT NULL,
  head_generation          INTEGER NOT NULL,
  version                  INTEGER NOT NULL DEFAULT 1,
  state                    TEXT NOT NULL,
  error                    TEXT NOT NULL DEFAULT '',
  failed_pre_execution     INTEGER NOT NULL DEFAULT 0,
  cleanup_status           TEXT NOT NULL DEFAULT 'unknown',
  isolation_evidence_json  TEXT NOT NULL DEFAULT '[]',
  sink_receipt_json        TEXT NOT NULL DEFAULT '',
  verified_hypervisor      TEXT NOT NULL DEFAULT '',
  cluster_run_json         TEXT NOT NULL DEFAULT '',
  replay_safe              INTEGER NOT NULL DEFAULT 0,
  cancel_requested         INTEGER NOT NULL DEFAULT 0,
  created_at               TEXT NOT NULL,
  updated_at               TEXT NOT NULL
);

CREATE TABLE isolated_job_labels (
  job_id TEXT NOT NULL REFERENCES isolated_jobs(id) ON DELETE CASCADE,
  key    TEXT NOT NULL,
  value  TEXT NOT NULL,
  PRIMARY KEY (job_id, key)
);

CREATE TABLE isolated_spans (
  job_id  TEXT NOT NULL REFERENCES isolated_jobs(id) ON DELETE CASCADE,
  span_id TEXT NOT NULL,
  data    TEXT NOT NULL,
  PRIMARY KEY (job_id, span_id)
);

-- Durable attempt ledger. Fences (fenced_never_admitted) are never garbage-collected.
CREATE TABLE isolated_placement_attempts (
  head            TEXT NOT NULL,
  head_job        TEXT NOT NULL,
  head_generation INTEGER NOT NULL,
  attempt         INTEGER NOT NULL,
  member          TEXT NOT NULL,
  member_job_id   TEXT NOT NULL UNIQUE,
  job_digest      TEXT NOT NULL,
  isolation_json  TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('admitted', 'fenced_never_admitted')),
  created_at      TEXT NOT NULL,
  fenced_at       TEXT,
  PRIMARY KEY (head, head_job, head_generation, attempt)
);

-- +goose Down
DROP TABLE isolated_placement_attempts;
DROP TABLE isolated_spans;
DROP TABLE isolated_job_labels;
DROP TABLE isolated_jobs;
