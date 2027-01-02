-- +goose Up
-- The principal subject that may replay a subscription's events and read its deliveries
-- without node:admin (empty: admins only).
ALTER TABLE webhook_subscriptions ADD COLUMN owner TEXT COLLATE "C" NOT NULL DEFAULT '';

-- Which lifecycle events of a job are due (bits: 1 started, 2 artifacts_ready, 4 finished)
-- and which have been queued for the webhook subscribers. A state change sets its bit in
-- event_due in the same statement, so an event a crash kept from being queued is found
-- (event_due has a bit event_queued lacks) and queued when the daemon starts again. The
-- jobs from before have nothing due.
ALTER TABLE jobs ADD COLUMN event_due BIGINT NOT NULL DEFAULT 0;
ALTER TABLE jobs ADD COLUMN event_queued BIGINT NOT NULL DEFAULT 0;
CREATE INDEX jobs_events_owed ON jobs (id) WHERE event_due <> event_queued;

-- +goose Down
DROP INDEX jobs_events_owed;
ALTER TABLE jobs DROP COLUMN event_queued;
ALTER TABLE jobs DROP COLUMN event_due;
ALTER TABLE webhook_subscriptions DROP COLUMN owner;
