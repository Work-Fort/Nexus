-- +goose Up
-- A device mapping may be attached to many VMs when shared, to one when
-- exclusive. Attachments move from devices.vm_id (left in place, cleared) to
-- their own table; exclusivity is checked per physical device (physical_key).
ALTER TABLE devices ADD COLUMN class TEXT NOT NULL DEFAULT '';
ALTER TABLE devices ADD COLUMN shared INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN physical_key TEXT NOT NULL DEFAULT '';
ALTER TABLE vms ADD COLUMN device_classes TEXT NOT NULL DEFAULT '[]';

CREATE TABLE device_attachments (
    device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    vm_id     TEXT NOT NULL REFERENCES vms(id) ON DELETE CASCADE,
    PRIMARY KEY (device_id, vm_id)
);
CREATE INDEX idx_device_attachments_vm_id ON device_attachments(vm_id);

INSERT INTO device_attachments (device_id, vm_id)
SELECT id, vm_id FROM devices WHERE vm_id IS NOT NULL AND vm_id <> '';
UPDATE devices SET vm_id = NULL;

-- +goose Down
UPDATE devices SET vm_id = (SELECT a.vm_id FROM device_attachments a WHERE a.device_id = devices.id ORDER BY a.vm_id LIMIT 1);
DROP INDEX IF EXISTS idx_device_attachments_vm_id;
DROP TABLE IF EXISTS device_attachments;
ALTER TABLE vms DROP COLUMN device_classes;
ALTER TABLE devices DROP COLUMN physical_key;
ALTER TABLE devices DROP COLUMN shared;
ALTER TABLE devices DROP COLUMN class;
