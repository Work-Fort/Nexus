-- +goose Up
-- Dynamic scheduler configuration stored in the database so config.yaml holds only bootstrap keys.
CREATE TABLE config_sections (
  section    TEXT COLLATE "C" PRIMARY KEY,
  payload    TEXT COLLATE "C" NOT NULL,
  updated_at BIGINT NOT NULL
);

CREATE TABLE config_tools (
  name       TEXT COLLATE "C" PRIMARY KEY,
  payload    TEXT COLLATE "C" NOT NULL,
  updated_at BIGINT NOT NULL
);

CREATE TABLE config_engines (
  name       TEXT COLLATE "C" PRIMARY KEY,
  payload    TEXT COLLATE "C" NOT NULL,
  updated_at BIGINT NOT NULL
);

-- +goose Down
DROP TABLE config_engines;
DROP TABLE config_tools;
DROP TABLE config_sections;
