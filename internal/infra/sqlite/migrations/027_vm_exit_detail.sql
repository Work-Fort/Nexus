-- +goose Up
ALTER TABLE vms ADD COLUMN exit_detail TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE vms DROP COLUMN exit_detail;
