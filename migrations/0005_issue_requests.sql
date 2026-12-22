-- Issues become provider-neutral and API-only: each row has its own id, a provider-qualified target and an external id.
ALTER TABLE issues ADD COLUMN IF NOT EXISTS id BIGINT GENERATED ALWAYS AS IDENTITY;
-- Guarded so a re-run, when issue_requests already references issues_pkey, leaves the key alone.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint c
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
        WHERE c.conrelid = 'issues'::regclass AND c.conname = 'issues_pkey' AND a.attname = 'incident_id'
    ) THEN
        ALTER TABLE issues DROP CONSTRAINT issues_pkey;
        ALTER TABLE issues ADD CONSTRAINT issues_pkey PRIMARY KEY (id);
    END IF;
END $$;
ALTER TABLE issues ALTER COLUMN incident_id DROP NOT NULL;
ALTER TABLE issues ALTER COLUMN fired DROP NOT NULL;
ALTER TABLE issues ADD COLUMN IF NOT EXISTS provider TEXT;
ALTER TABLE issues ADD COLUMN IF NOT EXISTS target TEXT;
ALTER TABLE issues ADD COLUMN IF NOT EXISTS external_id TEXT;

-- repo, number, fired and skip_reason are kept only as history of the removed alert path.
UPDATE issues SET provider = 'github', target = repo WHERE provider IS NULL AND repo IS NOT NULL;
UPDATE issues SET external_id = number::text WHERE external_id IS NULL AND number IS NOT NULL;

ALTER TABLE issues DROP CONSTRAINT IF EXISTS issues_created_has_number;
ALTER TABLE issues DROP CONSTRAINT IF EXISTS issues_state_check;
ALTER TABLE issues ADD CONSTRAINT issues_state_check CHECK (state IN ('pending', 'created', 'skipped', 'failed'));

-- Alert rows still pending have no request to write from now that the API is the only producer.
UPDATE issues SET state = 'failed', last_error_stage = 'retired', lease_token = NULL, lease_until = NULL, updated_at = now()
WHERE state = 'pending' AND incident_id IS NOT NULL;

ALTER TABLE issues DROP CONSTRAINT IF EXISTS issues_created_has_external_id;
ALTER TABLE issues ADD CONSTRAINT issues_created_has_external_id CHECK ((state = 'created') = (external_id IS NOT NULL));
ALTER TABLE issues DROP CONSTRAINT IF EXISTS issues_target_pair;
ALTER TABLE issues ADD CONSTRAINT issues_target_pair CHECK ((provider IS NULL) = (target IS NULL));

-- One row per accepted API request; the primary key makes a replayed idempotency key find the first request's issue.
CREATE TABLE IF NOT EXISTS issue_requests (
    idempotency_key TEXT PRIMARY KEY,
    request_hash    TEXT NOT NULL,
    issue_id        BIGINT NOT NULL UNIQUE REFERENCES issues (id),
    title           TEXT NOT NULL,
    body            TEXT NOT NULL,
    labels          TEXT[] NOT NULL DEFAULT '{}',
    incident_ref    TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Incidents get the opaque ref API callers link issues to; refs already printed on alert issues are kept.
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS ref TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS incidents_ref_idx ON incidents (ref);
UPDATE incidents i SET ref = s.ref FROM issues s WHERE s.incident_id = i.id AND i.ref IS NULL;
-- Incidents that never had an issue get a fresh ref in the inc-<16 hex> form the incident store mints.
UPDATE incidents SET ref = 'inc-' || substr(replace(gen_random_uuid()::text, '-', ''), 1, 16) WHERE ref IS NULL;
ALTER TABLE incidents ALTER COLUMN ref SET NOT NULL;
