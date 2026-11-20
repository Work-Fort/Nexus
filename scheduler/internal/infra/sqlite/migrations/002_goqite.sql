-- +goose Up
-- goqite's schema_sqlite.sql (maragu.dev/goqite v0.4.0): the notification outbox
-- +goose StatementBegin
create table goqite (
  id text primary key default ('m_' || lower(hex(randomblob(16)))),
  created text not null default (strftime('%Y-%m-%dT%H:%M:%fZ')),
  updated text not null default (strftime('%Y-%m-%dT%H:%M:%fZ')),
  queue text not null,
  body blob not null,
  timeout text not null default (strftime('%Y-%m-%dT%H:%M:%fZ')),
  received integer not null default 0,
  priority integer not null default 0
) strict;
-- +goose StatementEnd

-- +goose StatementBegin
create trigger goqite_updated_timestamp after update on goqite begin
  update goqite set updated = strftime('%Y-%m-%dT%H:%M:%fZ') where id = old.id;
end;
-- +goose StatementEnd

create index goqite_queue_priority_created_idx on goqite (queue, priority desc, created);

-- +goose Down
DROP TABLE IF EXISTS goqite;
