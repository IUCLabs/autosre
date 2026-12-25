-- Directed links between incidents: from_incident_id is <kind> to_incident_id. Each cites the incident_events row it was
-- written with; a link is retired, never deleted, when the transition that made it is undone.
CREATE TABLE IF NOT EXISTS incident_links (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    from_incident_id BIGINT NOT NULL REFERENCES incidents (id),
    to_incident_id   BIGINT NOT NULL REFERENCES incidents (id),
    kind             TEXT NOT NULL CHECK (kind IN ('duplicate_of', 'recurrence_of', 'related')),
    actor            TEXT NOT NULL,
    actor_class      TEXT NOT NULL CHECK (actor_class IN ('system', 'llm', 'human')),
    event_id         BIGINT REFERENCES incident_events (id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at       TIMESTAMPTZ,
    retired_event_id BIGINT REFERENCES incident_events (id),
    CONSTRAINT incident_links_not_self CHECK (from_incident_id <> to_incident_id),
    CONSTRAINT incident_links_retired_pair CHECK ((retired_at IS NULL) = (retired_event_id IS NULL))
);

-- An incident is a duplicate of at most one incident at a time and a recurrence of at most one.
CREATE UNIQUE INDEX IF NOT EXISTS incident_links_one_duplicate_of ON incident_links (from_incident_id)
    WHERE kind = 'duplicate_of' AND retired_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS incident_links_one_recurrence_of ON incident_links (from_incident_id)
    WHERE kind = 'recurrence_of';
CREATE UNIQUE INDEX IF NOT EXISTS incident_links_one_related ON incident_links (LEAST(from_incident_id, to_incident_id), GREATEST(from_incident_id, to_incident_id))
    WHERE kind = 'related' AND retired_at IS NULL;
CREATE INDEX IF NOT EXISTS incident_links_from_idx ON incident_links (from_incident_id) WHERE retired_at IS NULL;
CREATE INDEX IF NOT EXISTS incident_links_to_idx ON incident_links (to_incident_id) WHERE retired_at IS NULL;

-- Incidents opened before links existed after a closed one for the same alert are recurrences of it.
INSERT INTO incident_links (from_incident_id, to_incident_id, kind, actor, actor_class, event_id, created_at)
SELECT n.id, p.id, 'recurrence_of', 'autosre', 'system',
       (SELECT e.id FROM incident_events e WHERE e.incident_id = n.id AND e.from_state IS NULL ORDER BY e.id LIMIT 1),
       n.created_at
FROM incidents n
JOIN LATERAL (
    SELECT q.id, q.triage_state FROM incidents q WHERE q.fingerprint = n.fingerprint AND q.id < n.id ORDER BY q.id DESC LIMIT 1
) p ON p.triage_state = 'closed'
WHERE NOT EXISTS (SELECT 1 FROM incident_links l WHERE l.from_incident_id = n.id AND l.kind = 'recurrence_of');
