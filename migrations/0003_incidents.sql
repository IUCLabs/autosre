-- One row per incident; episode_starts_at is the newest alert episode attached, so a late event can be told from a new one.
CREATE TABLE IF NOT EXISTS incidents (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fingerprint       TEXT NOT NULL,
    state             TEXT NOT NULL CHECK (state IN ('open', 'resolved')),
    labels            JSONB NOT NULL,
    annotations       JSONB NOT NULL,
    first_starts_at   TIMESTAMPTZ NOT NULL,
    episode_starts_at TIMESTAMPTZ NOT NULL,
    resolved_at       TIMESTAMPTZ,
    reopen_count      INTEGER NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT incidents_resolved_at CHECK ((state = 'resolved') = (resolved_at IS NOT NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS incidents_one_open ON incidents (fingerprint) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS incidents_fingerprint_idx ON incidents (fingerprint, id);

ALTER TABLE inbox ADD COLUMN IF NOT EXISTS processed_at TIMESTAMPTZ;
ALTER TABLE inbox ADD COLUMN IF NOT EXISTS incident_id BIGINT REFERENCES incidents (id);

CREATE INDEX IF NOT EXISTS inbox_unprocessed_idx ON inbox (id) WHERE processed_at IS NULL;
CREATE INDEX IF NOT EXISTS inbox_incident_idx ON inbox (incident_id);
