-- An investigation of one incident, keyed by the caller's run_id; its status only moves forward and error is set only when it failed.
CREATE TABLE IF NOT EXISTS investigation_runs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL REFERENCES incidents (id),
    run_id      TEXT NOT NULL,
    actor       TEXT NOT NULL,
    actor_class TEXT NOT NULL CHECK (actor_class IN ('llm', 'human')),
    via         TEXT,
    subject     TEXT,
    status      TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    error       TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT investigation_runs_run UNIQUE (incident_id, run_id),
    CONSTRAINT investigation_runs_error CHECK ((status = 'failed') = (error IS NOT NULL)),
    CONSTRAINT investigation_runs_via_subject CHECK ((via IS NULL) = (subject IS NULL))
);

-- What an investigator found; run_pk is NULL for a finding a person added outside any run. Never updated or deleted.
CREATE TABLE IF NOT EXISTS incident_findings (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id BIGINT NOT NULL REFERENCES incidents (id),
    run_pk      BIGINT REFERENCES investigation_runs (id),
    actor       TEXT NOT NULL,
    actor_class TEXT NOT NULL CHECK (actor_class IN ('llm', 'human')),
    via         TEXT,
    subject     TEXT,
    kind        TEXT NOT NULL CHECK (kind IN ('observation', 'hypothesis', 'cause', 'impact', 'mitigation')),
    text        TEXT NOT NULL,
    evidence    JSONB NOT NULL DEFAULT '[]',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT incident_findings_via_subject CHECK ((via IS NULL) = (subject IS NULL))
);

CREATE INDEX IF NOT EXISTS incident_findings_incident_idx ON incident_findings (incident_id, id);

-- A run's one triage recommendation; it never moves the incident, a person accepts it through triage.
CREATE TABLE IF NOT EXISTS incident_recommendations (
    id                    BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id           BIGINT NOT NULL REFERENCES incidents (id),
    run_pk                BIGINT NOT NULL REFERENCES investigation_runs (id),
    actor                 TEXT NOT NULL,
    actor_class           TEXT NOT NULL CHECK (actor_class IN ('llm', 'human')),
    via                   TEXT,
    subject               TEXT,
    state                 TEXT NOT NULL CHECK (state IN ('needs_info', 'will_fix', 'wont_fix', 'duplicate')),
    duplicate_of          BIGINT REFERENCES incidents (id),
    rationale             TEXT NOT NULL,
    confidence            TEXT NOT NULL CHECK (confidence IN ('low', 'medium', 'high')),
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT incident_recommendations_one_per_run UNIQUE (run_pk),
    CONSTRAINT incident_recommendations_duplicate_of CHECK ((state = 'duplicate') = (duplicate_of IS NOT NULL)),
    CONSTRAINT incident_recommendations_via_subject CHECK ((via IS NULL) = (subject IS NULL))
);

CREATE INDEX IF NOT EXISTS incident_recommendations_incident_idx ON incident_recommendations (incident_id, id);

-- Timeline rows that are not transitions keep the triage state they were made in as both from_state and to_state.
ALTER TABLE incident_events ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'triage';
ALTER TABLE incident_events DROP CONSTRAINT IF EXISTS incident_events_kind_check;
ALTER TABLE incident_events ADD CONSTRAINT incident_events_kind_check CHECK (kind IN ('triage', 'run', 'finding', 'recommendation'));
