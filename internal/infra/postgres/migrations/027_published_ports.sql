-- +goose Up
CREATE TABLE node_settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE published_ports (
    vm_id     TEXT    NOT NULL,
    endpoint  TEXT    NOT NULL,
    host_port INTEGER NOT NULL UNIQUE,
    PRIMARY KEY (vm_id, endpoint)
);

-- +goose Down
DROP TABLE published_ports;
DROP TABLE node_settings;
