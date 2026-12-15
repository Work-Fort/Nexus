-- +goose Up
ALTER TABLE vms ADD COLUMN stop_grace_sec INTEGER NOT NULL DEFAULT 0;
ALTER TABLE vms ADD COLUMN drain_deadline TEXT;
ALTER TABLE vms ADD COLUMN stop_hold INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE vms DROP COLUMN stop_hold;
ALTER TABLE vms DROP COLUMN drain_deadline;
ALTER TABLE vms DROP COLUMN stop_grace_sec;
