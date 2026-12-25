-- The issue poller records what the provider reports about issues autosre created; closed_at is null while the issue is open.
ALTER TABLE issues ADD COLUMN IF NOT EXISTS closed_at TIMESTAMPTZ;
ALTER TABLE issues ADD COLUMN IF NOT EXISTS close_reason TEXT;
ALTER TABLE issues ADD COLUMN IF NOT EXISTS polled_at TIMESTAMPTZ;

ALTER TABLE issues DROP CONSTRAINT IF EXISTS issues_closed_is_created;
ALTER TABLE issues ADD CONSTRAINT issues_closed_is_created CHECK (closed_at IS NULL OR state = 'created');

-- The poller walks created issues least recently polled first.
CREATE INDEX IF NOT EXISTS issues_poll_idx ON issues (polled_at NULLS FIRST, id) WHERE state = 'created';

-- The close sweep finds fixed incidents both resolved and fixed for a while.
CREATE INDEX IF NOT EXISTS incidents_fixed_settled_idx ON incidents (GREATEST(resolved_at, triage_at)) WHERE triage_state = 'fixed' AND state = 'resolved';
