-- +goose Up
-- Credential custody: a drive that holds (or held) a private key is never
-- copied off this node and mounts read-only in its one bound VM.
ALTER TABLE drives ADD COLUMN credential_protected BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE drives ADD COLUMN credential_vm_id TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE drives DROP COLUMN credential_vm_id;
ALTER TABLE drives DROP COLUMN credential_protected;
