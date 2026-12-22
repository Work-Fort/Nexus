-- +goose Up
ALTER TABLE vms ADD COLUMN container_user TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN additional_gids TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN allow_root BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE vms ADD COLUMN allow_root_reason TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE vms DROP COLUMN allow_root_reason;
ALTER TABLE vms DROP COLUMN allow_root;
ALTER TABLE vms DROP COLUMN additional_gids;
ALTER TABLE vms DROP COLUMN container_user;
