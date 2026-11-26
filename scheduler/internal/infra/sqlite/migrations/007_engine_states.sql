-- +goose Up
-- Named engine states: the settings of one configured engine that a job may refer to by
-- name. Rows only: the program knows no engine state by name. verify is the last check, as
-- JSON, or empty when the state changed since.
CREATE TABLE engine_states (
  name        TEXT PRIMARY KEY,
  description TEXT NOT NULL DEFAULT '',
  server      TEXT NOT NULL,
  hash        TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  verify      TEXT NOT NULL DEFAULT ''
);

-- +goose Down
DROP TABLE engine_states;
