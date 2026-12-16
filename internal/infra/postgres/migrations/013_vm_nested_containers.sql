-- +goose Up
ALTER TABLE vms ADD COLUMN nested_containers BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE vms DROP COLUMN nested_containers;
