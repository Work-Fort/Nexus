-- +goose Up
-- job.finished of a head's isolated job: due is set in the same statement as the terminal state,
-- queued once the webhook queue took the event, so a stop in between only delays it. Additive and
-- isolated_jobs only, so the downgrade barrier stays.
ALTER TABLE isolated_jobs ADD COLUMN finish_event_due INTEGER NOT NULL DEFAULT 0;
ALTER TABLE isolated_jobs ADD COLUMN finish_event_queued INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE isolated_jobs DROP COLUMN finish_event_queued;
ALTER TABLE isolated_jobs DROP COLUMN finish_event_due;
