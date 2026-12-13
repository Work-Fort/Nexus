-- +goose Up
ALTER TABLE drives ADD COLUMN read_only BOOLEAN NOT NULL DEFAULT FALSE;

-- +goose Down
ALTER TABLE drives DROP COLUMN read_only;
