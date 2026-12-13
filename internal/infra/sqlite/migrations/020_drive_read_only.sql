-- +goose Up
ALTER TABLE drives ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE drives DROP COLUMN read_only;
