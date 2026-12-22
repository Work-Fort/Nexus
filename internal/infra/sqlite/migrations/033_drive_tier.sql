-- +goose Up
ALTER TABLE drives ADD COLUMN tier TEXT NOT NULL DEFAULT 'hot';
ALTER TABLE drives ADD COLUMN pin_hot INTEGER NOT NULL DEFAULT 0;
ALTER TABLE drives ADD COLUMN tier_updated_at TEXT;

-- +goose Down
ALTER TABLE drives DROP COLUMN tier_updated_at;
ALTER TABLE drives DROP COLUMN pin_hot;
ALTER TABLE drives DROP COLUMN tier;
