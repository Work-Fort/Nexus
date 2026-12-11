-- +goose Up
ALTER TABLE drives ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN idle_timeout_sec INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN max_duration_sec INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE vms DROP COLUMN max_duration_sec;
ALTER TABLE vms DROP COLUMN idle_timeout_sec;
ALTER TABLE drives DROP COLUMN owner;
