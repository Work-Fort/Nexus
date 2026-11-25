-- +goose Up
-- The occupancy ledger: every interval during which a lane of a machine was occupied, idle or
-- not watched by the daemon. Intervals of one lane tile time: each starts where the one
-- before it ended. An open interval has no end_ms; the daemon closes it at the next change.
-- Times are milliseconds since the Unix epoch (UTC).
CREATE TABLE usage_intervals (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  machine       TEXT NOT NULL DEFAULT '',
  lane          TEXT NOT NULL,
  slot          INTEGER NOT NULL DEFAULT 0,
  kind          TEXT NOT NULL,
  job_id        TEXT NOT NULL DEFAULT '',
  owner         TEXT NOT NULL DEFAULT '',
  step          TEXT NOT NULL DEFAULT '',
  tool          TEXT NOT NULL DEFAULT '',
  job_kind      TEXT NOT NULL DEFAULT '',
  kind_source   TEXT NOT NULL DEFAULT '',
  server_kind   TEXT NOT NULL DEFAULT '',
  server_detail TEXT NOT NULL DEFAULT '',
  start_ms      INTEGER NOT NULL,
  end_ms        INTEGER,
  source        TEXT NOT NULL DEFAULT 'live',
  approx        INTEGER NOT NULL DEFAULT 0,
  approx_reason TEXT NOT NULL DEFAULT '',
  alerted       INTEGER NOT NULL DEFAULT 0
);
-- a lane has at most one open interval
CREATE UNIQUE INDEX usage_open ON usage_intervals (machine, lane, slot) WHERE end_ms IS NULL;
CREATE INDEX usage_lane_start ON usage_intervals (machine, lane, slot, start_ms);
CREATE INDEX usage_job ON usage_intervals (job_id);

-- small named values of the ledger (the heartbeat the recovery after a crash reads)
CREATE TABLE usage_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- +goose Down
DROP TABLE usage_meta;
DROP TABLE usage_intervals;
