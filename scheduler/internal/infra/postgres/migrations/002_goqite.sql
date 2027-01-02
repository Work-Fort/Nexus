-- +goose Up
-- goqite's schema_postgres.sql (maragu.dev/goqite v0.4.0): the notification and webhook
-- queues. The ids come from gen_random_uuid(), which needs no extension (pgcrypto does).
-- +goose StatementBegin
CREATE FUNCTION goqite_update_timestamp() RETURNS trigger AS $$
BEGIN
  NEW.updated = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TABLE goqite (
  id       TEXT PRIMARY KEY DEFAULT ('m_' || replace(gen_random_uuid()::text, '-', '')),
  created  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated  TIMESTAMPTZ NOT NULL DEFAULT now(),
  queue    TEXT NOT NULL,
  body     BYTEA NOT NULL,
  timeout  TIMESTAMPTZ NOT NULL DEFAULT now(),
  received INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 0
);

CREATE TRIGGER goqite_updated_timestamp BEFORE UPDATE ON goqite
  FOR EACH ROW EXECUTE FUNCTION goqite_update_timestamp();

CREATE INDEX goqite_queue_priority_created_idx ON goqite (queue, priority DESC, created);

-- +goose Down
DROP TABLE goqite;
DROP FUNCTION goqite_update_timestamp();
