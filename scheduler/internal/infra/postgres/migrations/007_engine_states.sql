-- +goose Up
-- Named engine states: the settings of one configured engine that a job may refer to by
-- name. Rows only: the program knows no engine state by name. verify is the last check, as
-- JSON, or empty when the state changed since.
CREATE TABLE engine_states (
  name        TEXT COLLATE "C" PRIMARY KEY,
  description TEXT COLLATE "C" NOT NULL DEFAULT '',
  server      TEXT COLLATE "C" NOT NULL,
  hash        TEXT COLLATE "C" NOT NULL,
  created_at  BIGINT NOT NULL,
  updated_at  BIGINT NOT NULL,
  verify      TEXT COLLATE "C" NOT NULL DEFAULT ''
);

-- +goose Down
DROP TABLE engine_states;
