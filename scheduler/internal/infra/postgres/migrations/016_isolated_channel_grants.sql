-- +goose Up
-- Durable per-generation grants for the KATA_INFERENCE single-endpoint host vsock channel
-- (additive; older binaries ignore the table).
CREATE TABLE isolated_channel_grants (
  sandbox_generation TEXT COLLATE "C" NOT NULL,
  member_job_id      TEXT COLLATE "C" NOT NULL,
  attempt            BIGINT NOT NULL,
  endpoint_name      TEXT COLLATE "C" NOT NULL,
  allowed_route      TEXT COLLATE "C" NOT NULL,
  allowed_models     TEXT COLLATE "C" NOT NULL,
  max_tokens         BIGINT NOT NULL,
  request_budget     BIGINT NOT NULL,
  token_budget       BIGINT NOT NULL,
  max_concurrency    BIGINT NOT NULL,
  requests_used      BIGINT NOT NULL DEFAULT 0,
  tokens_used        BIGINT NOT NULL DEFAULT 0,
  state              TEXT COLLATE "C" NOT NULL CHECK (state IN ('active', 'revoked')),
  reason             TEXT COLLATE "C" NOT NULL DEFAULT '',
  created_at         TEXT COLLATE "C" NOT NULL,
  updated_at         TEXT COLLATE "C" NOT NULL,
  PRIMARY KEY (sandbox_generation, member_job_id, attempt)
);

-- +goose Down
DROP TABLE isolated_channel_grants;
