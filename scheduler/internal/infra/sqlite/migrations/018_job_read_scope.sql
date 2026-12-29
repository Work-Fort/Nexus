-- +goose Up
-- The authenticated identity that submitted a job, recorded by the daemon (never from the job
-- document). Rows stored before this migration keep '' and fail closed: when a policy is in
-- force only admins read them. Additive: older binaries ignore the column.
ALTER TABLE jobs ADD COLUMN submitted_by TEXT NOT NULL DEFAULT '';
CREATE INDEX jobs_submitted_by ON jobs (submitted_by);

-- +goose Down
DROP INDEX jobs_submitted_by;
ALTER TABLE jobs DROP COLUMN submitted_by;
