-- +goose Up
-- Revocable hashed agent/service API keys (nxk_ prefix).
CREATE TABLE api_keys (
  id         TEXT COLLATE "C" PRIMARY KEY,
  identity   TEXT COLLATE "C" NOT NULL,
  token_hash TEXT COLLATE "C" NOT NULL UNIQUE,
  prefix     TEXT COLLATE "C" NOT NULL,
  created_at TEXT COLLATE "C" NOT NULL,
  expires_at TEXT COLLATE "C" NOT NULL,
  revoked_at TEXT COLLATE "C"
);

CREATE INDEX idx_api_keys_identity ON api_keys(identity);

-- +goose Down
DROP TABLE api_keys;
