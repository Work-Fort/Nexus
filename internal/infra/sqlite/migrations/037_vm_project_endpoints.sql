-- +goose Up
ALTER TABLE vms ADD COLUMN project_id TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN endpoints TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE vms DROP COLUMN endpoints;
ALTER TABLE vms DROP COLUMN project_id;
