-- +goose Up
ALTER TABLE vms ADD COLUMN nested_containers INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE vms DROP COLUMN nested_containers;
