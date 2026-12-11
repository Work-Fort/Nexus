-- +goose Up
-- Dynamic scheduler configuration stored in SQLite so config.yaml holds only bootstrap keys.
CREATE TABLE config_sections (
  section    TEXT PRIMARY KEY,
  payload    TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE config_tools (
  name       TEXT PRIMARY KEY,
  payload    TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE config_engines (
  name       TEXT PRIMARY KEY,
  payload    TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

-- +goose Down
DROP TABLE config_engines;
DROP TABLE config_tools;
DROP TABLE config_sections;
