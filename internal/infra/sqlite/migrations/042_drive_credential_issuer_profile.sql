-- +goose Up
-- The named issuer profile a drive credential was enrolled through ('' is the
-- node's default issuer). Recovery and renewal always use the stored profile.
ALTER TABLE drive_credentials ADD COLUMN issuer_profile TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE drive_credentials DROP COLUMN issuer_profile;
