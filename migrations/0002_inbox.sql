-- One row per (fingerprint, status, starts_at): repeats update last_seen, a refire after resolve has a new starts_at.
CREATE TABLE IF NOT EXISTS inbox (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    fingerprint   TEXT NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('firing', 'resolved')),
    starts_at     TIMESTAMPTZ NOT NULL,
    ends_at       TIMESTAMPTZ,
    labels        JSONB NOT NULL,
    annotations   JSONB NOT NULL,
    generator_url TEXT NOT NULL DEFAULT '',
    source        TEXT NOT NULL CHECK (source IN ('webhook', 'poll')),
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_count    BIGINT NOT NULL DEFAULT 1,
    raw           JSONB NOT NULL,
    CONSTRAINT inbox_key UNIQUE (fingerprint, status, starts_at)
);

CREATE INDEX IF NOT EXISTS inbox_last_seen_idx ON inbox (last_seen);
