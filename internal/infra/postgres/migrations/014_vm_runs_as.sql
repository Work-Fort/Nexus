-- +goose Up
ALTER TABLE vms ADD COLUMN runs_as TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE vms DROP COLUMN runs_as;
