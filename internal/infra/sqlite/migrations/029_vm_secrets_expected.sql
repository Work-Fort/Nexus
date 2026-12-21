-- +goose Up
ALTER TABLE vms ADD COLUMN secrets_expected BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE vms DROP COLUMN secrets_expected;
