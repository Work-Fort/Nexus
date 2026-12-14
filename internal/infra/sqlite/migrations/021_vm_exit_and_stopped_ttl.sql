-- +goose Up
ALTER TABLE vms ADD COLUMN last_exit_code INTEGER;
ALTER TABLE vms ADD COLUMN exit_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN stopped_ttl_sec INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE vms DROP COLUMN stopped_ttl_sec;
ALTER TABLE vms DROP COLUMN exit_reason;
ALTER TABLE vms DROP COLUMN last_exit_code;
