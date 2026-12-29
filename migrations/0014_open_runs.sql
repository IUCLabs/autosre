-- The agent job controller reads its open runs every tick; finished runs are most of the table.
CREATE INDEX IF NOT EXISTS investigation_runs_open_idx ON investigation_runs (actor, id) WHERE status IN ('queued', 'running');
