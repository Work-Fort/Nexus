-- +goose Up
-- Revocable hashed agent/service API keys (nxk_ prefix).
CREATE TABLE api_keys (
  id         TEXT PRIMARY KEY,
  identity   TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  prefix     TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT
);

CREATE INDEX idx_api_keys_identity ON api_keys(identity);

-- +goose Down
DROP TABLE api_keys;
