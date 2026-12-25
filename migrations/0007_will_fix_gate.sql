-- An issue for an incident not in will_fix waits as held; will_fix releases it to pending, wont_fix or duplicate cancels it.
ALTER TABLE issues DROP CONSTRAINT IF EXISTS issues_state_check;
ALTER TABLE issues ADD CONSTRAINT issues_state_check CHECK (state IN ('pending', 'created', 'skipped', 'failed', 'held', 'cancelled'));

-- The triage event that released or cancelled a held issue.
ALTER TABLE issues ADD COLUMN IF NOT EXISTS triage_event_id BIGINT REFERENCES incident_events (id);

CREATE INDEX IF NOT EXISTS issues_incident_state_idx ON issues (incident_id, state) WHERE incident_id IS NOT NULL;

-- API issues name their incident only in issue_requests; linking them once also holds any still unsent for an incident nobody accepted.
UPDATE issues s
SET incident_id = i.id,
    state = CASE WHEN s.state = 'pending' AND i.triage_state <> 'will_fix' THEN 'held' ELSE s.state END,
    lease_token = CASE WHEN s.state = 'pending' AND i.triage_state <> 'will_fix' THEN NULL ELSE s.lease_token END,
    lease_until = CASE WHEN s.state = 'pending' AND i.triage_state <> 'will_fix' THEN NULL ELSE s.lease_until END,
    updated_at = now()
FROM issue_requests r JOIN incidents i ON i.ref = r.incident_ref
WHERE r.issue_id = s.id AND s.incident_id IS NULL;
