-- +goose Up
-- VM memory limits are kept in MiB. memory_gib stays, rounded up, so an older
-- binary still reads a usable limit after a rollback.
ALTER TABLE vms ADD COLUMN memory_mib INTEGER NOT NULL DEFAULT 0;
UPDATE vms SET memory_mib = memory_gib * 1024;

-- +goose Down
UPDATE vms SET memory_gib = (memory_mib + 1023) / 1024;
ALTER TABLE vms DROP COLUMN memory_mib;
