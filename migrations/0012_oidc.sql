-- A person acting through a delegate is audited with the delegate's name (via) and their OIDC sub, so a delegated move cannot pass for a static actor's.
ALTER TABLE incident_events ADD COLUMN IF NOT EXISTS via TEXT;
ALTER TABLE incident_events ADD COLUMN IF NOT EXISTS subject TEXT;
ALTER TABLE incident_events DROP CONSTRAINT IF EXISTS incident_events_via_subject;
ALTER TABLE incident_events ADD CONSTRAINT incident_events_via_subject CHECK ((via IS NULL) = (subject IS NULL));

ALTER TABLE incidents ADD COLUMN IF NOT EXISTS triage_via TEXT;
ALTER TABLE incidents ADD COLUMN IF NOT EXISTS triage_subject TEXT;
ALTER TABLE incidents DROP CONSTRAINT IF EXISTS incidents_triage_via_subject;
ALTER TABLE incidents ADD CONSTRAINT incidents_triage_via_subject CHECK ((triage_via IS NULL) = (triage_subject IS NULL));
