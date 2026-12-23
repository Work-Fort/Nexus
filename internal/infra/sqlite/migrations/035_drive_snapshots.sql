-- +goose Up
-- Drive snapshots outlive their drive, so drive_id has no foreign key.
CREATE TABLE drive_snapshots (
    id              TEXT PRIMARY KEY,
    drive_id        TEXT NOT NULL,
    drive_name      TEXT NOT NULL,
    node_id         TEXT NOT NULL DEFAULT '',
    owner           TEXT NOT NULL DEFAULT '',
    tags            TEXT NOT NULL DEFAULT '[]',
    size_bytes      INTEGER NOT NULL DEFAULT 0,
    name            TEXT NOT NULL,
    kind            TEXT NOT NULL,
    schedule_id     TEXT,
    created_at      TEXT NOT NULL,
    created_by      TEXT NOT NULL DEFAULT '',
    expires_at      TEXT,
    exclusive_bytes INTEGER NOT NULL DEFAULT 0,
    deleted_at      TEXT,
    deleted_by      TEXT NOT NULL DEFAULT '',
    delete_reason   TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX idx_drive_snapshots_live_name ON drive_snapshots(drive_id, name) WHERE deleted_at IS NULL;
CREATE INDEX idx_drive_snapshots_drive ON drive_snapshots(drive_id);
CREATE INDEX idx_drive_snapshots_deleted_at ON drive_snapshots(deleted_at);

ALTER TABLE drives ADD COLUMN snapshot_space_bytes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE drives ADD COLUMN snapshot_qgroup TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE drives DROP COLUMN snapshot_qgroup;
ALTER TABLE drives DROP COLUMN snapshot_space_bytes;
DROP INDEX IF EXISTS idx_drive_snapshots_deleted_at;
DROP INDEX IF EXISTS idx_drive_snapshots_drive;
DROP INDEX IF EXISTS idx_drive_snapshots_live_name;
DROP TABLE IF EXISTS drive_snapshots;
