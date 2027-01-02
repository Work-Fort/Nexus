-- +goose Up
-- Isolated jobs live only in these tables, never in jobs or cluster_jobs, so binaries that predate
-- isolated placement can neither see, run, cancel nor requeue them (the downgrade barrier).
CREATE TABLE isolated_jobs (
  id                       TEXT COLLATE "C" PRIMARY KEY,
  raw_job                  BYTEA NOT NULL,
  job_digest               TEXT COLLATE "C" NOT NULL,
  isolation_json           TEXT COLLATE "C" NOT NULL,
  head_generation          BIGINT NOT NULL,
  version                  BIGINT NOT NULL DEFAULT 1,
  state                    TEXT COLLATE "C" NOT NULL,
  error                    TEXT COLLATE "C" NOT NULL DEFAULT '',
  failed_pre_execution     BIGINT NOT NULL DEFAULT 0,
  cleanup_status           TEXT COLLATE "C" NOT NULL DEFAULT 'unknown',
  isolation_evidence_json  TEXT COLLATE "C" NOT NULL DEFAULT '[]',
  sink_receipt_json        TEXT COLLATE "C" NOT NULL DEFAULT '',
  verified_hypervisor      TEXT COLLATE "C" NOT NULL DEFAULT '',
  cluster_run_json         TEXT COLLATE "C" NOT NULL DEFAULT '',
  replay_safe              BIGINT NOT NULL DEFAULT 0,
  cancel_requested         BIGINT NOT NULL DEFAULT 0,
  created_at               TEXT COLLATE "C" NOT NULL,
  updated_at               TEXT COLLATE "C" NOT NULL
);

CREATE TABLE isolated_job_labels (
  job_id TEXT COLLATE "C" NOT NULL REFERENCES isolated_jobs(id) ON DELETE CASCADE,
  key    TEXT COLLATE "C" NOT NULL,
  value  TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (job_id, key)
);

CREATE TABLE isolated_spans (
  job_id  TEXT COLLATE "C" NOT NULL REFERENCES isolated_jobs(id) ON DELETE CASCADE,
  span_id TEXT COLLATE "C" NOT NULL,
  data    TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (job_id, span_id)
);

-- Durable attempt ledger. Fences (fenced_never_admitted) are never garbage-collected.
CREATE TABLE isolated_placement_attempts (
  head            TEXT COLLATE "C" NOT NULL,
  head_job        TEXT COLLATE "C" NOT NULL,
  head_generation BIGINT NOT NULL,
  attempt         BIGINT NOT NULL,
  member          TEXT COLLATE "C" NOT NULL,
  member_job_id   TEXT COLLATE "C" NOT NULL UNIQUE,
  job_digest      TEXT COLLATE "C" NOT NULL,
  isolation_json  TEXT COLLATE "C" NOT NULL,
  status          TEXT COLLATE "C" NOT NULL CHECK (status IN ('admitted', 'fenced_never_admitted')),
  created_at      TEXT COLLATE "C" NOT NULL,
  fenced_at       TEXT COLLATE "C",
  PRIMARY KEY (head, head_job, head_generation, attempt)
);

-- +goose Down
DROP TABLE isolated_placement_attempts;
DROP TABLE isolated_spans;
DROP TABLE isolated_job_labels;
DROP TABLE isolated_jobs;
