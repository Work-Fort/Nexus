-- +goose Up
-- From here on the numbers are PostgreSQL's own: these tables exist only where several
-- daemons can reach one database.
--
-- The leadership of this database: one row. A daemon that got the leader lock raises epoch,
-- and every write checks, holding the row FOR SHARE, that the epoch is still its own; so once
-- a new leader has raised it, nothing of a former one commits.
CREATE TABLE scheduler_leadership (
  id          SMALLINT PRIMARY KEY CHECK (id = 1),
  epoch       BIGINT NOT NULL,
  holder      TEXT NOT NULL,
  acquired_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE scheduler_leadership;
