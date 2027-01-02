-- +goose Up
-- The lane a job runs in: "main" (one job at a time, with the model server) or "background"
-- (never touches the server). Rows written before this migration are main jobs.
ALTER TABLE jobs ADD COLUMN lane TEXT COLLATE "C" NOT NULL DEFAULT 'main';
CREATE INDEX jobs_lane_state ON jobs (lane, state);

-- +goose Down
DROP INDEX jobs_lane_state;
ALTER TABLE jobs DROP COLUMN lane;
