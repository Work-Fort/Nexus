-- +goose Up
-- Named states: what the model server runs while the queue has no experiment. Rows only:
-- the program knows no state by name.
CREATE TABLE states (
  name        TEXT PRIMARY KEY,
  description TEXT NOT NULL DEFAULT '',
  server      TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  seed        TEXT NOT NULL DEFAULT ''
);

-- which seed content was last applied under a name; kept when the state is removed, so a
-- removed state is not brought back by its seed
CREATE TABLE state_seeds (
  name       TEXT PRIMARY KEY,
  hash       TEXT NOT NULL,
  applied_at INTEGER NOT NULL
);

CREATE TABLE state_changes (
  id   INTEGER PRIMARY KEY AUTOINCREMENT,
  at   INTEGER NOT NULL,
  body TEXT NOT NULL
);

-- +goose Down
DROP TABLE state_changes;
DROP TABLE state_seeds;
DROP TABLE states;
