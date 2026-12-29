-- A human-set order for the agent queue: pinned incidents are picked first by position, the rest newest first. A pin whose
-- incident left the queue is ignored and dropped at the next move.
CREATE TABLE IF NOT EXISTS agent_queue_pins (
    incident_id BIGINT PRIMARY KEY REFERENCES incidents (id),
    position    BIGINT NOT NULL,
    actor       TEXT NOT NULL,
    actor_class TEXT NOT NULL CHECK (actor_class = 'human'),
    via         TEXT,
    subject     TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT agent_queue_pins_via_subject CHECK ((via IS NULL) = (subject IS NULL))
);

-- One row; version moves on every human change to the order, so a move made against an older view is refused.
CREATE TABLE IF NOT EXISTS agent_queue_state (
    id      BOOLEAN PRIMARY KEY DEFAULT true CHECK (id),
    version BIGINT NOT NULL DEFAULT 0
);

INSERT INTO agent_queue_state (id) VALUES (true) ON CONFLICT (id) DO NOTHING;

ALTER TABLE incident_events DROP CONSTRAINT IF EXISTS incident_events_kind_check;
ALTER TABLE incident_events ADD CONSTRAINT incident_events_kind_check CHECK (kind IN ('triage', 'run', 'finding', 'recommendation', 'queue'));

-- The queue view lists automatic runs that finished recently.
CREATE INDEX IF NOT EXISTS investigation_runs_recent_idx ON investigation_runs (updated_at DESC) WHERE automatic;
