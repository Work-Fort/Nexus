-- +goose Up
-- Readings of the machine's cumulative energy counter (microjoules), taken by the daemon at
-- every change of the occupancy ledger and at least every few minutes. An interval's energy
-- is the counter's change between its start and its end, worked out from these rows.
CREATE TABLE usage_energy_readings (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  machine   TEXT NOT NULL DEFAULT '',
  at_ms     INTEGER NOT NULL,
  energy_uj INTEGER NOT NULL,
  range_uj  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX usage_energy_at ON usage_energy_readings (machine, at_ms);

-- +goose Down
DROP TABLE usage_energy_readings;
