-- +goose Up
-- The authenticated identity that created the VM, empty when there was none.
ALTER TABLE vms ADD COLUMN creator TEXT NOT NULL DEFAULT '';
-- Exec tokens that have not ended, by the SHA-256 of the token.
CREATE TABLE vm_exec_tokens (
    id         TEXT   NOT NULL PRIMARY KEY,
    vm_id      TEXT   NOT NULL,
    token_hash TEXT   NOT NULL UNIQUE,
    owner      TEXT   NOT NULL,
    run_id     TEXT   NOT NULL DEFAULT '', -- empty: the VM's next run
    created_at INTEGER NOT NULL, -- Unix milliseconds
    expires_at INTEGER NOT NULL
);
CREATE INDEX idx_vm_exec_tokens_vm ON vm_exec_tokens (vm_id);
-- One row: how long a token lasts when neither the request nor the VM has a limit.
CREATE TABLE exec_token_settings (
    id              INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    default_ttl_sec INTEGER NOT NULL CHECK (default_ttl_sec > 0)
);
INSERT INTO exec_token_settings (id, default_ttl_sec) VALUES (1, 900);

-- +goose Down
DROP TABLE exec_token_settings;
DROP TABLE vm_exec_tokens;
ALTER TABLE vms DROP COLUMN creator;
