-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
ALTER TABLE vms ADD COLUMN node_id TEXT NOT NULL DEFAULT '';
ALTER TABLE drives ADD COLUMN node_id TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_vms_node_id ON vms(node_id);
CREATE INDEX idx_drives_node_id ON drives(node_id);

-- +goose Down
DROP INDEX IF EXISTS idx_drives_node_id;
DROP INDEX IF EXISTS idx_vms_node_id;
ALTER TABLE drives DROP COLUMN IF EXISTS node_id;
ALTER TABLE vms DROP COLUMN IF EXISTS node_id;
