-- +goose Up
-- Who may read an ordinary job. submitted_by: the authenticated submitter, recorded by the
-- daemon as "<auth method>:<identity>" (never from the job document). hive_project_id: the
-- verified Hive project the job is bound to at submit; it never changes. Rows stored before
-- this migration keep '' for both and fail closed: only admins (node:admin, job:read_all)
-- read them, and no project is inferred for them later. Additive: older binaries ignore them.
ALTER TABLE jobs ADD COLUMN submitted_by TEXT COLLATE "C" NOT NULL DEFAULT '';
ALTER TABLE jobs ADD COLUMN hive_project_id TEXT COLLATE "C" NOT NULL DEFAULT '';
CREATE INDEX jobs_submitted_by ON jobs (submitted_by);
CREATE INDEX jobs_hive_project_id ON jobs (hive_project_id);

-- +goose Down
DROP INDEX jobs_hive_project_id;
DROP INDEX jobs_submitted_by;
ALTER TABLE jobs DROP COLUMN hive_project_id;
ALTER TABLE jobs DROP COLUMN submitted_by;
