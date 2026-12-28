-- +goose Up
-- Durable per-generation grants for the KATA_INFERENCE single-endpoint host vsock channel
-- (additive; older binaries ignore the table).
CREATE TABLE isolated_channel_grants (
  sandbox_generation TEXT NOT NULL,
  member_job_id      TEXT NOT NULL,
  attempt            INTEGER NOT NULL,
  endpoint_name      TEXT NOT NULL,
  allowed_route      TEXT NOT NULL,
  allowed_models     TEXT NOT NULL,
  max_tokens         INTEGER NOT NULL,
  request_budget     INTEGER NOT NULL,
  token_budget       INTEGER NOT NULL,
  max_concurrency    INTEGER NOT NULL,
  requests_used      INTEGER NOT NULL DEFAULT 0,
  tokens_used        INTEGER NOT NULL DEFAULT 0,
  state              TEXT NOT NULL CHECK (state IN ('active', 'revoked')),
  reason             TEXT NOT NULL DEFAULT '',
  created_at         TEXT NOT NULL,
  updated_at         TEXT NOT NULL,
  PRIMARY KEY (sandbox_generation, member_job_id, attempt)
);

-- +goose Down
DROP TABLE isolated_channel_grants;
