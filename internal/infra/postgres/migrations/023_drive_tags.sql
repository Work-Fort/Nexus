-- +goose Up
ALTER TABLE drives ADD COLUMN tags TEXT NOT NULL DEFAULT '[]';

-- +goose Down
ALTER TABLE drives DROP COLUMN tags;
