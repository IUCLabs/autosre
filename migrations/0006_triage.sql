-- Triage state lives beside the alert status in incidents.state; an incident stays open until triage_state is closed.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS triage_state TEXT NOT NULL DEFAULT 'new';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS triage_reason TEXT;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS triage_actor TEXT NOT NULL DEFAULT 'autosre';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS triage_actor_class TEXT NOT NULL DEFAULT 'system';
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS triage_at TIMESTAMPTZ;
UPDATE incidents SET triage_at = created_at WHERE triage_at IS NULL;
ALTER TABLE incidents ALTER COLUMN triage_at SET DEFAULT now();
ALTER TABLE incidents ALTER COLUMN triage_at SET NOT NULL;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS wont_fix_refires INTEGER NOT NULL DEFAULT 0;

ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_triage_state_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_triage_state_check
    CHECK (triage_state IN ('new', 'investigating', 'needs_info', 'will_fix', 'wont_fix', 'duplicate', 'fixed', 'closed'));
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_triage_actor_class_check;
ALTER TABLE incidents ADD CONSTRAINT incidents_triage_actor_class_check CHECK (triage_actor_class IN ('system', 'llm', 'human'));

-- One row per triage transition, including creation; never updated or deleted.
CREATE TABLE IF NOT EXISTS incident_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL REFERENCES incidents (id),
    from_state  TEXT,
    to_state    TEXT NOT NULL,
    actor       TEXT NOT NULL,
    actor_class TEXT NOT NULL CHECK (actor_class IN ('system', 'llm', 'human')),
    reason      TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS incident_events_incident_idx ON incident_events (incident_id, id);

INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, created_at)
SELECT i.id, NULL, 'new', 'autosre', 'system', i.created_at
FROM incidents i
WHERE NOT EXISTS (SELECT 1 FROM incident_events e WHERE e.incident_id = i.id);

-- Incidents a later one superseded under the old cooldown rule are closed, so each fingerprint keeps one open incident.
WITH superseded AS (
    UPDATE incidents i
    SET triage_state = 'closed', triage_reason = 'superseded before triage existed', triage_at = now()
    WHERE i.triage_state = 'new'
      AND EXISTS (SELECT 1 FROM incidents n WHERE n.fingerprint = i.fingerprint AND n.id > i.id)
      AND NOT EXISTS (SELECT 1 FROM incident_events e WHERE e.incident_id = i.id AND e.from_state IS NOT NULL)
    RETURNING i.id
)
INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, reason)
SELECT id, 'new', 'closed', 'autosre', 'system', 'superseded before triage existed' FROM superseded;

DROP INDEX IF EXISTS incidents_one_open;
CREATE UNIQUE INDEX IF NOT EXISTS incidents_one_active ON incidents (fingerprint) WHERE triage_state <> 'closed';
CREATE INDEX IF NOT EXISTS incidents_triage_idx ON incidents (triage_state, id);
