-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
ALTER TABLE vms ADD COLUMN env TEXT NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE vms DROP COLUMN env;
