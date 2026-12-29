-- automatic marks a run autosre queued for the agent; job_started_at is when its Job was first known to exist, so a run
-- whose Job could never be created can be told from one that ran.
ALTER TABLE investigation_runs ADD COLUMN IF NOT EXISTS automatic BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE investigation_runs ADD COLUMN IF NOT EXISTS job_started_at TIMESTAMPTZ;

-- The agent job controller reads its open runs every tick; finished runs are most of the table.
CREATE INDEX IF NOT EXISTS investigation_runs_open_idx ON investigation_runs (actor, id) WHERE automatic AND status IN ('queued', 'running');
