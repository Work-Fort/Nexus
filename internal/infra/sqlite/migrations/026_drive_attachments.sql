-- +goose Up
-- A drive may be attached read-only to many VMs plus writable to at most
-- one. Attachments move from drives.vm_id/read_only (left in place, unused
-- and cleared) to their own table.
CREATE TABLE drive_attachments (
    drive_id  TEXT NOT NULL REFERENCES drives(id) ON DELETE CASCADE,
    vm_id     TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    read_only INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (drive_id, vm_id)
);

CREATE INDEX idx_drive_attachments_vm_id ON drive_attachments(vm_id);
CREATE UNIQUE INDEX idx_drive_attachments_one_writer ON drive_attachments(drive_id) WHERE read_only = 0;

INSERT INTO drive_attachments (drive_id, vm_id, read_only)
SELECT id, vm_id, read_only FROM drives WHERE vm_id IS NOT NULL AND vm_id <> '';

UPDATE drives SET vm_id = NULL, read_only = 0;

-- +goose Down
-- Keeps one attachment per drive (the writer if there is one).
UPDATE drives SET
    vm_id = (SELECT a.vm_id FROM drive_attachments a WHERE a.drive_id = drives.id ORDER BY a.read_only, a.vm_id LIMIT 1),
    read_only = COALESCE((SELECT a.read_only FROM drive_attachments a WHERE a.drive_id = drives.id ORDER BY a.read_only, a.vm_id LIMIT 1), 0);
DROP INDEX IF EXISTS idx_drive_attachments_one_writer;
DROP INDEX IF EXISTS idx_drive_attachments_vm_id;
DROP TABLE IF EXISTS drive_attachments;
