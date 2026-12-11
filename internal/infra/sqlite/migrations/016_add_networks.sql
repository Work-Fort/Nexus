-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
CREATE TABLE networks (
    id             TEXT PRIMARY KEY,
    node_id        TEXT NOT NULL DEFAULT '',
    name           TEXT NOT NULL UNIQUE,
    cidr           TEXT NOT NULL UNIQUE,
    gateway        TEXT NOT NULL,
    bridge_name    TEXT NOT NULL UNIQUE,
    isolation      TEXT NOT NULL DEFAULT 'vpc',
    vpn_expose     INTEGER NOT NULL DEFAULT 0,
    firewall_rules TEXT NOT NULL DEFAULT '[]',
    created_at     TEXT NOT NULL
);

ALTER TABLE vms ADD COLUMN network_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_vms_network_id ON vms(network_id);

-- +goose Down
DROP INDEX IF EXISTS idx_vms_network_id;
ALTER TABLE vms DROP COLUMN network_id;
DROP TABLE IF EXISTS networks;
