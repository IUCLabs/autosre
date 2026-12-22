-- One row per incident that may get an issue; the primary key is the one-issue-per-incident guarantee.
CREATE TABLE IF NOT EXISTS issues (
    incident_id      BIGINT PRIMARY KEY REFERENCES incidents (id),
    ref              TEXT NOT NULL UNIQUE,
    fired            BOOLEAN NOT NULL,
    state            TEXT NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'created', 'skipped')),
    repo             TEXT,
    number           INTEGER,
    attempts         INTEGER NOT NULL DEFAULT 0,
    first_attempt_at TIMESTAMPTZ,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_token      TEXT,
    lease_until      TIMESTAMPTZ,
    last_error_stage TEXT,
    skip_reason      TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT issues_created_has_number CHECK ((state = 'created') = (number IS NOT NULL AND repo IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS issues_pending_idx ON issues (next_attempt_at) WHERE state = 'pending';
