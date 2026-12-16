-- +goose Up
-- Job labels (also in the stored spec), one row each, for the job list's label filter.
CREATE TABLE job_labels (
  job_id TEXT NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
  key    TEXT NOT NULL,
  value  TEXT NOT NULL,
  PRIMARY KEY (job_id, key)
);
CREATE INDEX job_labels_key_value ON job_labels (key, value);

-- Webhook subscriptions (admin-managed). The secret is kept to sign with; the API never
-- returns it after the create.
CREATE TABLE webhook_subscriptions (
  id              TEXT PRIMARY KEY,
  url             TEXT NOT NULL,
  secret          TEXT NOT NULL,
  label_filter    TEXT NOT NULL DEFAULT '[]',
  events          TEXT NOT NULL DEFAULT '[]',
  created_at      INTEGER NOT NULL,
  disabled        INTEGER NOT NULL DEFAULT 0,
  disabled_reason TEXT NOT NULL DEFAULT '',
  last_seq        INTEGER NOT NULL DEFAULT 0
);

-- Every event queued for a subscription, with its exact body (a retry and a replay send the
-- same bytes). seq increases per subscription; webhook_id is the Standard Webhooks id.
CREATE TABLE webhook_events (
  subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions (id) ON DELETE CASCADE,
  seq             INTEGER NOT NULL,
  webhook_id      TEXT NOT NULL,
  type            TEXT NOT NULL,
  body            BLOB NOT NULL,
  created_at      INTEGER NOT NULL,
  status          TEXT NOT NULL DEFAULT 'pending', -- pending, delivered, failed
  attempts        INTEGER NOT NULL DEFAULT 0,
  delivered_at    INTEGER,
  PRIMARY KEY (subscription_id, seq)
);
CREATE INDEX webhook_events_created ON webhook_events (created_at);

-- Delivery attempts, newest last.
CREATE TABLE webhook_deliveries (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions (id) ON DELETE CASCADE,
  seq             INTEGER NOT NULL,
  webhook_id      TEXT NOT NULL,
  type            TEXT NOT NULL,
  attempted_at    INTEGER NOT NULL,
  status_code     INTEGER NOT NULL DEFAULT 0,
  error           TEXT NOT NULL DEFAULT '',
  next_retry_at   INTEGER,
  replay          INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX webhook_deliveries_sub ON webhook_deliveries (subscription_id, id);
CREATE INDEX webhook_deliveries_attempted ON webhook_deliveries (attempted_at);

-- +goose Down
DROP TABLE webhook_deliveries;
DROP TABLE webhook_events;
DROP TABLE webhook_subscriptions;
DROP TABLE job_labels;
