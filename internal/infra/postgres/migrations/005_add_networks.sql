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
    vpn_expose     BOOLEAN NOT NULL DEFAULT FALSE,
    firewall_rules JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL
);

ALTER TABLE vms ADD COLUMN network_id TEXT NOT NULL DEFAULT '';
CREATE INDEX idx_vms_network_id ON vms(network_id);

-- +goose Down
DROP INDEX IF EXISTS idx_vms_network_id;
ALTER TABLE vms DROP COLUMN IF EXISTS network_id;
DROP TABLE IF EXISTS networks;
