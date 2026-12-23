-- +goose Up
-- Snapshot schedules (docs/drive-snapshots-design.md, rule 6). The selector
-- is one drive (drive_id), an owner and/or tags, or every drive (all_drives).
CREATE TABLE drive_snapshot_schedules (
    id                   TEXT PRIMARY KEY,
    name                 TEXT NOT NULL UNIQUE,
    drive_id             TEXT NOT NULL DEFAULT '',
    owner                TEXT NOT NULL DEFAULT '',
    tags                 TEXT NOT NULL DEFAULT '[]',
    all_drives           INTEGER NOT NULL DEFAULT 0,
    interval_seconds     INTEGER NOT NULL,
    offset_seconds       INTEGER NOT NULL DEFAULT 0,
    keep                 INTEGER NOT NULL,
    max_age_seconds      INTEGER NOT NULL DEFAULT 0,
    snapshot_space_bytes INTEGER NOT NULL DEFAULT 0,
    enabled              INTEGER NOT NULL DEFAULT 1,
    created_by           TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL,
    last_run_at          TEXT,
    last_error           TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_drive_snapshots_schedule ON drive_snapshots(schedule_id);

-- +goose Down
DROP INDEX IF EXISTS idx_drive_snapshots_schedule;
DROP TABLE IF EXISTS drive_snapshot_schedules;
