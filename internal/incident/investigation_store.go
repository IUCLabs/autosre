package incident

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/auth"
)

// lockIncidentSQL serialises investigation writes on one incident, so the caps hold and each event records the state it was made in.
const lockIncidentSQL = `SELECT id, triage_state FROM incidents WHERE ref = $1 FOR NO KEY UPDATE`

const runCols = `id, run_id, status, error, actor, actor_class, via, subject, created_at, updated_at,
EXISTS (SELECT 1 FROM run_transcripts t WHERE t.run_pk = investigation_runs.id)`

const runByIDSQL = `SELECT ` + runCols + ` FROM investigation_runs WHERE incident_id = $1 AND run_id = $2 FOR UPDATE`

// countRunsSQL leaves out automatic runs that never got a Job; MaxAutoAttempts bounds those.
const countRunsSQL = `SELECT count(*) FROM investigation_runs r WHERE r.incident_id = $1 AND r.actor_class = 'llm' AND NOT ` + neverStarted

const insertRunSQL = `INSERT INTO investigation_runs (incident_id, run_id, actor, actor_class, via, subject, status, error, automatic)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING created_at, updated_at`

// updateRunSQL marks an automatic run started when its owner moves it, since only its Job holds the owner's token.
const updateRunSQL = `UPDATE investigation_runs SET status = $2, error = $3, updated_at = now(),
job_started_at = CASE WHEN $4::boolean AND automatic THEN coalesce(job_started_at, now()) ELSE job_started_at END
WHERE id = $1 RETURNING updated_at`

const countFindingsSQL = `SELECT count(*) FROM incident_findings WHERE incident_id = $1 AND actor_class = 'llm'`

// sameFindingSQL finds an identical earlier finding by the same actor, evidence included, so a retried write returns it instead of adding another.
const sameFindingSQL = `SELECT created_at FROM incident_findings
WHERE incident_id = $1 AND run_pk IS NOT DISTINCT FROM $2 AND kind = $3 AND text = $4 AND actor = $5 AND actor_class = $6 AND subject IS NOT DISTINCT FROM $7
AND evidence = $8::jsonb
ORDER BY id LIMIT 1`

const insertFindingSQL = `INSERT INTO incident_findings (incident_id, run_pk, actor, actor_class, via, subject, kind, text, evidence)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
RETURNING created_at`

const insertRecommendationSQL = `INSERT INTO incident_recommendations (incident_id, run_pk, actor, actor_class, via, subject, state, duplicate_of, rationale, confidence)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT (run_pk) DO NOTHING
RETURNING created_at`

// noteSQL records a non-transition event in the incident's current state.
const noteSQL = `INSERT INTO incident_events (incident_id, from_state, to_state, actor, actor_class, reason, via, subject, kind)
VALUES ($1, $2, $2, $3, $4, $5, $6, $7, $8)`

const runsSQL = `SELECT ` + runCols + ` FROM investigation_runs WHERE incident_id = $1 ORDER BY id`

const findingsSQL = `SELECT r.run_id, f.kind, f.text, f.evidence, f.actor, f.actor_class, f.via, f.created_at
FROM incident_findings f LEFT JOIN investigation_runs r ON r.id = f.run_pk
WHERE f.incident_id = $1
ORDER BY f.id`

const recommendationsSQL = `SELECT r.run_id, c.state, d.ref, c.rationale, c.confidence, c.actor, c.actor_class, c.via, c.created_at
FROM incident_recommendations c
JOIN investigation_runs r ON r.id = c.run_pk
LEFT JOIN incidents d ON d.id = c.duplicate_of
WHERE c.incident_id = $1
ORDER BY c.id`

type lockedIncident struct {
	id    int64
	state string
}

func lockIncident(ctx context.Context, tx pgx.Tx, ref string) (lockedIncident, error) {
	var l lockedIncident
	err := tx.QueryRow(ctx, lockIncidentSQL, ref).Scan(&l.id, &l.state)
	if errors.Is(err, pgx.ErrNoRows) {
		return l, ErrNotFound
	}
	return l, err
}

func scanRun(row pgx.Row) (int64, Run, error) {
	var pk int64
	var r Run
	var runErr, via, subject *string
	if err := row.Scan(&pk, &r.RunID, &r.Status, &runErr, &r.Actor, &r.ActorClass, &via, &subject, &r.CreatedAt, &r.UpdatedAt, &r.HasTranscript); err != nil {
		return 0, Run{}, err
	}
	r.Error, r.Via, r.Subject = deref(runErr), deref(via), deref(subject)
	r.CreatedAt, r.UpdatedAt = r.CreatedAt.UTC(), r.UpdatedAt.UTC()
	return pk, r, nil
}

// ownedRun finds the run a finding or recommendation is written under: it must exist and belong to the actor.
func ownedRun(ctx context.Context, tx pgx.Tx, incidentID int64, runID string, a auth.Actor) (int64, Run, error) {
	pk, r, err := scanRun(tx.QueryRow(ctx, runByIDSQL, incidentID, runID))
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return 0, Run{}, ErrRunNotFound
	case err != nil:
		return 0, Run{}, err
	case !OwnsRun(r, a):
		return 0, Run{}, ErrRunOwner
	}
	return pk, r, nil
}

// openRun is ownedRun for a new write, so the run must also still be open.
func openRun(ctx context.Context, tx pgx.Tx, incidentID int64, runID string, a auth.Actor) (int64, error) {
	pk, r, err := ownedRun(ctx, tx, incidentID, runID, a)
	if err == nil && RunFinished(r.Status) {
		return 0, ErrRunFinished
	}
	return pk, err
}

func note(ctx context.Context, tx pgx.Tx, inc lockedIncident, a auth.Actor, kind, reason string) error {
	_, err := tx.Exec(ctx, noteSQL, inc.id, inc.state, a.Name, string(a.Class), reason, nullString(a.Via), nullString(a.Subject), kind)
	return err
}

// RecordRun starts a run or moves its status on, recording an event for each change; a repeated status changes nothing.
// Only the owner moves a run, except that autosre or any person may fail an open one.
// With For set, autosre queues a new automatic run owned by that llm actor, only on an incident whose only runs are fewer
// than MaxAutoAttempts automatic ones that never got a Job, and drops the incident's agent queue pin; nothing else may name For.
func (s *TriageStore) RecordRun(ctx context.Context, u RunUpdate) (Run, bool, error) {
	owner := u.Actor
	if u.For != (auth.Actor{}) {
		if !MayQueueFor(u.Actor, u.For, u.Status) {
			return Run{}, false, ErrActorClass
		}
		owner = u.For
	} else if !MayInvestigate(u.Actor) && !MayFailRun(u.Actor, u.Status) {
		return Run{}, false, ErrActorClass
	}
	var out Run
	changed := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if u.For != (auth.Actor{}) {
			if _, err := tx.Exec(ctx, shareQueueSQL); err != nil {
				return err
			}
		}
		inc, err := lockIncident(ctx, tx, u.Ref)
		if err != nil {
			return err
		}
		runErr := nullString(u.Error)
		if u.Status != RunFailed {
			runErr = nil
		}
		pk, cur, err := scanRun(tx.QueryRow(ctx, runByIDSQL, inc.id, u.RunID))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			if !MayInvestigate(owner) {
				return ErrRunNotFound
			}
			if changed, err = CheckRunStatus("", u.Status); err != nil {
				return err
			}
			if u.For != (auth.Actor{}) {
				var blocked bool
				if err := tx.QueryRow(ctx, autoBlockedSQL, inc.id, MaxAutoAttempts).Scan(&blocked); err != nil {
					return err
				}
				if blocked {
					return ErrRunExists
				}
			}
			if err := underCap(ctx, tx, countRunsSQL, inc.id, owner, MaxRuns); err != nil {
				return err
			}
			out = Run{RunID: u.RunID, Status: u.Status, Actor: owner.Name, ActorClass: string(owner.Class), Via: owner.Via, Subject: owner.Subject}
			if err := tx.QueryRow(ctx, insertRunSQL, inc.id, u.RunID, owner.Name, string(owner.Class), nullString(owner.Via),
				nullString(owner.Subject), u.Status, runErr, u.For != (auth.Actor{})).Scan(&out.CreatedAt, &out.UpdatedAt); err != nil {
				return err
			}
			if u.For != (auth.Actor{}) {
				if _, err := tx.Exec(ctx, deletePinSQL, inc.id); err != nil {
					return err
				}
			}
		case err != nil:
			return err
		default:
			if !OwnsRun(cur, owner) && !MayFailRun(u.Actor, u.Status) {
				return ErrRunOwner
			}
			out = cur
			if changed, err = CheckRunStatus(cur.Status, u.Status); err != nil || !changed {
				return err
			}
			if err := tx.QueryRow(ctx, updateRunSQL, pk, u.Status, runErr, OwnsRun(cur, u.Actor)).Scan(&out.UpdatedAt); err != nil {
				return err
			}
			out.Status = u.Status
		}
		out.Error = ""
		if runErr != nil {
			out.Error = u.Error
		}
		out.CreatedAt, out.UpdatedAt = out.CreatedAt.UTC(), out.UpdatedAt.UTC()
		reason := fmt.Sprintf("run %s %s", u.RunID, u.Status)
		if owner != u.Actor {
			reason += " for " + owner.Name
		}
		return note(ctx, tx, inc, u.Actor, EventRun, reason)
	})
	if err != nil {
		return Run{}, false, err
	}
	return out, changed, nil
}

// underCap refuses an llm write once the incident holds max llm rows of the kind countSQL counts; people are not capped.
func underCap(ctx context.Context, tx pgx.Tx, countSQL string, incidentID int64, a auth.Actor, max int) error {
	if a.Class != auth.ClassLLM {
		return nil
	}
	var n int
	if err := tx.QueryRow(ctx, countSQL, incidentID).Scan(&n); err != nil {
		return err
	}
	if n >= max {
		return ErrTooMany
	}
	return nil
}

// AddFinding records a finding and its event; under a run it must be the run's actor and the run must be open, and an llm must name one.
// Repeating a finding the actor already made returns the stored one with created false and writes nothing.
func (s *TriageStore) AddFinding(ctx context.Context, f NewFinding) (Finding, bool, error) {
	if !MayInvestigate(f.Actor) {
		return Finding{}, false, ErrActorClass
	}
	if f.RunID == "" && f.Actor.Class == auth.ClassLLM {
		return Finding{}, false, ErrRunRequired
	}
	created := false
	out := Finding{RunID: f.RunID, Kind: f.Kind, Text: f.Text, Evidence: f.Evidence, Actor: f.Actor.Name, ActorClass: string(f.Actor.Class), Via: f.Actor.Via}
	if out.Evidence == nil {
		out.Evidence = []Evidence{}
	}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		inc, err := lockIncident(ctx, tx, f.Ref)
		if err != nil {
			return err
		}
		var runPK any
		var run Run
		if f.RunID != "" {
			var pk int64
			if pk, run, err = ownedRun(ctx, tx, inc.id, f.RunID, f.Actor); err != nil {
				return err
			}
			runPK = pk
		}
		// The repeat lookup comes before the open-run check, so a retry that lands after the run finished still gets its finding back.
		err = tx.QueryRow(ctx, sameFindingSQL, inc.id, runPK, f.Kind, f.Text, f.Actor.Name, string(f.Actor.Class), nullString(f.Actor.Subject),
			out.Evidence).Scan(&out.CreatedAt)
		switch {
		case err == nil:
			out.CreatedAt = out.CreatedAt.UTC()
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		if RunFinished(run.Status) {
			return ErrRunFinished
		}
		if err := underCap(ctx, tx, countFindingsSQL, inc.id, f.Actor, MaxFindings); err != nil {
			return err
		}
		created = true
		if err := tx.QueryRow(ctx, insertFindingSQL, inc.id, runPK, f.Actor.Name, string(f.Actor.Class), nullString(f.Actor.Via),
			nullString(f.Actor.Subject), f.Kind, f.Text, out.Evidence).Scan(&out.CreatedAt); err != nil {
			return err
		}
		out.CreatedAt = out.CreatedAt.UTC()
		reason := f.Kind + " finding"
		if f.RunID != "" {
			reason += " in run " + f.RunID
		}
		return note(ctx, tx, inc, f.Actor, EventFinding, reason)
	})
	if err != nil {
		return Finding{}, false, err
	}
	return out, created, nil
}

// AddRecommendation records a run's one recommendation and its event; it never changes the incident's triage state.
func (s *TriageStore) AddRecommendation(ctx context.Context, r NewRecommendation) (Recommendation, error) {
	if !MayInvestigate(r.Actor) {
		return Recommendation{}, ErrActorClass
	}
	if (r.State == TriageDuplicate) != (r.DuplicateOf != "") {
		return Recommendation{}, ErrTargetRequired
	}
	if r.DuplicateOf != "" && r.DuplicateOf == r.Ref {
		return Recommendation{}, ErrTargetSelf
	}
	out := Recommendation{RunID: r.RunID, State: r.State, DuplicateOf: r.DuplicateOf, Rationale: r.Rationale, Confidence: r.Confidence,
		Actor: r.Actor.Name, ActorClass: string(r.Actor.Class), Via: r.Actor.Via}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		inc, err := lockIncident(ctx, tx, r.Ref)
		if err != nil {
			return err
		}
		runPK, err := openRun(ctx, tx, inc.id, r.RunID, r.Actor)
		if err != nil {
			return err
		}
		var target any
		if r.DuplicateOf != "" {
			var id int64
			err := tx.QueryRow(ctx, idByRefSQL, r.DuplicateOf).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrTargetNotFound
			}
			if err != nil {
				return err
			}
			target = id
		}
		err = tx.QueryRow(ctx, insertRecommendationSQL, inc.id, runPK, r.Actor.Name, string(r.Actor.Class), nullString(r.Actor.Via),
			nullString(r.Actor.Subject), r.State, target, r.Rationale, r.Confidence).Scan(&out.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRecommended
		}
		if err != nil {
			return err
		}
		out.CreatedAt = out.CreatedAt.UTC()
		return note(ctx, tx, inc, r.Actor, EventRecommendation, fmt.Sprintf("recommends %s (%s confidence) in run %s", r.State, r.Confidence, r.RunID))
	})
	if err != nil {
		return Recommendation{}, err
	}
	return out, nil
}

// loadInvestigation fills d's runs, findings and recommendations, oldest first; MaxRuns and MaxFindings bound the llm's share.
func loadInvestigation(ctx context.Context, tx pgx.Tx, d *Detail) error {
	d.Runs, d.Findings, d.Recommendations = []Run{}, []Finding{}, []Recommendation{}
	rows, err := tx.Query(ctx, runsSQL, d.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		_, r, err := scanRun(rows)
		if err != nil {
			rows.Close()
			return err
		}
		d.Runs = append(d.Runs, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, findingsSQL, d.ID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var f Finding
		var runID, via *string
		if err := rows.Scan(&runID, &f.Kind, &f.Text, &f.Evidence, &f.Actor, &f.ActorClass, &via, &f.CreatedAt); err != nil {
			rows.Close()
			return err
		}
		f.RunID, f.Via, f.CreatedAt = deref(runID), deref(via), f.CreatedAt.UTC()
		if f.Evidence == nil {
			f.Evidence = []Evidence{}
		}
		d.Findings = append(d.Findings, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, recommendationsSQL, d.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var c Recommendation
		var dup, via *string
		if err := rows.Scan(&c.RunID, &c.State, &dup, &c.Rationale, &c.Confidence, &c.Actor, &c.ActorClass, &via, &c.CreatedAt); err != nil {
			return err
		}
		c.DuplicateOf, c.Via, c.CreatedAt = deref(dup), deref(via), c.CreatedAt.UTC()
		d.Recommendations = append(d.Recommendations, c)
	}
	return rows.Err()
}
