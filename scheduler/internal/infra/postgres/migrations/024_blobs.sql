-- +goose Up
-- Files kept in the database (scheduler.blobs.backend: database): bundles, and the logs,
-- outputs and spans of ended jobs. Times are milliseconds since the Unix epoch (UTC).

-- The entries of each owner's tree. A file's content is the chunks of blob_id; empty for what
-- has none. The entry "." is the tree itself.
CREATE TABLE blob_files (
  space       TEXT COLLATE "C" NOT NULL CHECK (space IN ('bundle', 'result')),
  owner       TEXT COLLATE "C" NOT NULL, -- a bundle's name or a job's ID
  path        TEXT COLLATE "C" NOT NULL,
  kind        TEXT COLLATE "C" NOT NULL CHECK (kind IN ('file', 'dir', 'link', 'other')),
  mode        BIGINT NOT NULL,
  blob_id     TEXT COLLATE "C" NOT NULL DEFAULT '',
  size        BIGINT NOT NULL DEFAULT 0,
  sha256      TEXT COLLATE "C" NOT NULL DEFAULT '',
  modified_ms BIGINT NOT NULL,
  PRIMARY KEY (space, owner, path)
);
CREATE INDEX blob_files_blob ON blob_files (blob_id);

-- Content in pieces, without gaps from offset 0. Chunks that no file names are garbage of a
-- write that did not end.
CREATE TABLE blob_chunks (
  blob_id      TEXT COLLATE "C" NOT NULL,
  start_offset BIGINT NOT NULL,
  data         BYTEA NOT NULL,
  PRIMARY KEY (blob_id, start_offset)
);

-- +goose Down
DROP TABLE blob_chunks;
DROP TABLE blob_files;
