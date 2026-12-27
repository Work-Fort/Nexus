-- +goose Up
-- Replay records of keyed creates and the state conditional cleanup checks
-- (workfort.nexus.v1 keyed_create_api.proto).
CREATE TABLE keyed_records (
    caller          TEXT    NOT NULL,
    owner           TEXT    NOT NULL,
    operation       TEXT    NOT NULL,
    idem_key        TEXT    NOT NULL,
    request_hash    TEXT    NOT NULL,
    status          TEXT    NOT NULL,
    kind            TEXT    NOT NULL,
    resource_id     TEXT    NOT NULL DEFAULT '',
    create_revision BIGINT  NOT NULL DEFAULT 0,
    revision        BIGINT  NOT NULL DEFAULT 0,
    ever_used       INTEGER NOT NULL DEFAULT 0,
    fenced          INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT    NOT NULL,
    PRIMARY KEY (caller, owner, operation, idem_key)
);
CREATE INDEX idx_keyed_records_resource ON keyed_records (kind, resource_id);

-- +goose Down
DROP TABLE keyed_records;
