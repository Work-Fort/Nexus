-- +goose Up
ALTER TABLE vms ADD COLUMN shares TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE vms DROP COLUMN IF EXISTS shares;
