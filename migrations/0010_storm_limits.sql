-- A storm holds new incidents for one rule (alertname) or for all rules; the global scope uses rule ''.
-- Opening a storm while no other is active is the storm notice (notice = true).
CREATE TABLE IF NOT EXISTS storms (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scope      TEXT NOT NULL CHECK (scope IN ('rule', 'global')),
    rule       TEXT NOT NULL,
    notice     BOOLEAN NOT NULL,
    started_at TIMESTAMPTZ NOT NULL,
    hold_until TIMESTAMPTZ NOT NULL,
    calm_until TIMESTAMPTZ NOT NULL,
    trips      INTEGER NOT NULL DEFAULT 1,
    ended_at   TIMESTAMPTZ,
    CONSTRAINT storms_calm_after_hold CHECK (calm_until >= hold_until AND hold_until >= started_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS storms_one_active ON storms (scope, rule) WHERE ended_at IS NULL;

-- A held inbox row stays unprocessed until deferred_until; storm_id records the storm that held it.
ALTER TABLE inbox ADD COLUMN IF NOT EXISTS deferred_until TIMESTAMPTZ;
ALTER TABLE inbox ADD COLUMN IF NOT EXISTS storm_id BIGINT REFERENCES storms (id);

-- The claim reads lapsed holds from inbox_deferred_idx and the rest from inbox_ready_idx, never scanning held rows.
CREATE INDEX IF NOT EXISTS inbox_deferred_idx ON inbox (deferred_until, id) WHERE processed_at IS NULL AND deferred_until IS NOT NULL;
CREATE INDEX IF NOT EXISTS inbox_ready_idx ON inbox (id) WHERE processed_at IS NULL AND deferred_until IS NULL;
CREATE INDEX IF NOT EXISTS inbox_storm_idx ON inbox (storm_id) WHERE storm_id IS NOT NULL;

-- admitted_at is the processor's clock when it inserted the incident, the clock storm windows are counted on.
-- Existing incidents keep NULL and are not counted; the default covers inserts by a replica on the previous release.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS admitted_at TIMESTAMPTZ;
ALTER TABLE incidents ALTER COLUMN admitted_at SET DEFAULT now();
CREATE INDEX IF NOT EXISTS incidents_admitted_idx ON incidents (admitted_at) WHERE admitted_at IS NOT NULL;
