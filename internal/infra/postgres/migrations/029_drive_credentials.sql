-- +goose Up
-- Non-secret state of the credentials enrolled on drives. No keys, tokens or
-- certificate bodies are stored here.
CREATE TABLE drive_credentials (
    drive_id        TEXT NOT NULL,
    enrollment_id   TEXT NOT NULL,
    node_id         TEXT NOT NULL DEFAULT '',
    principal_id    TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    request_hash    TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL,
    csr_fingerprint TEXT NOT NULL DEFAULT '',
    csr_pem         TEXT NOT NULL DEFAULT '',
    cert_serial     TEXT NOT NULL DEFAULT '',
    cert_sha256     TEXT NOT NULL DEFAULT '',
    not_before      TEXT NOT NULL DEFAULT '',
    not_after       TEXT NOT NULL DEFAULT '',
    last_renewed_at TEXT NOT NULL DEFAULT '',
    created_at      TEXT NOT NULL DEFAULT '',
    updated_at      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (drive_id, enrollment_id)
);

-- +goose Down
DROP TABLE drive_credentials;
