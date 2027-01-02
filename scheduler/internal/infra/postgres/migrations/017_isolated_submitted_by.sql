-- +goose Up
-- The canonical authenticated principal (with its identity namespace, e.g. "mtls:<subject>") that
-- submitted an isolated job. Immutable once written; never taken from the job's free-form owner.
-- Empty means no verified submitter: only node:admin (or the local unauthenticated daemon) may
-- read the job. Additive and isolated_jobs only, so the downgrade barrier stays.
ALTER TABLE isolated_jobs ADD COLUMN submitted_by TEXT COLLATE "C" NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE isolated_jobs DROP COLUMN submitted_by;
