package api

import (
	"context"
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Outcome of a submission.
type Outcome int

const (
	Accepted Outcome = iota
	Duplicate
	Conflict
)

// ErrUnknownIncidentRef means incident_ref names no incident.
var ErrUnknownIncidentRef = errors.New("incident_ref does not exist")

// Issue states the API sets on a new row: queued for the writer, or held until its incident is will_fix.
const (
	StatePending = "pending"
	StateHeld    = "held"
)

// Submission is a validated, rendered request ready to queue.
type Submission struct {
	Key         string
	Hash        string
	Ref         string
	Target      provider.Target
	Title       string
	Body        string
	Labels      []string
	IncidentRef string
}

// Status is what a caller may read back about an issue; never its body.
type Status struct {
	Ref        string `json:"ref"`
	State      string `json:"state"`
	Target     string `json:"target,omitempty"`
	Provider   string `json:"provider,omitempty"`
	Repo       string `json:"repo,omitempty"`
	ExternalID string `json:"external_id,omitempty"`
	Number     int    `json:"number,omitempty"`
}

func newStatus(ref, state string, prov, target, externalID *string) Status {
	st := Status{Ref: ref, State: state}
	if prov != nil && target != nil {
		st.Provider, st.Repo = *prov, *target
		st.Target = provider.Target{Provider: *prov, Path: *target}.String()
	}
	if externalID != nil {
		st.ExternalID = *externalID
		if n, err := strconv.Atoi(*externalID); err == nil {
			st.Number = n
		}
	}
	return st
}

// Store queues API requests as issue rows for the shared writer.
type Store interface {
	Submit(ctx context.Context, s Submission) (Status, Outcome, error)
	Lookup(ctx context.Context, ref string) (Status, bool, error)
	List(ctx context.Context, f issue.ListFilter) ([]issue.Summary, error)
}

const byKeySQL = `SELECT r.request_hash, i.ref, i.state, i.provider, i.target, i.external_id
FROM issue_requests r JOIN issues i ON i.id = r.issue_id
WHERE r.idempotency_key = $1`

// incidentGateSQL share-locks the incident so a concurrent triage, which takes the row FOR NO KEY UPDATE, either sees this
// issue when it releases or cancels held ones, or has already committed the state this reads; FOR KEY SHARE would not
// conflict with that lock.
const incidentGateSQL = `SELECT id, triage_state = 'will_fix' FROM incidents WHERE ref = $1 FOR SHARE`

const insertIssueSQL = `INSERT INTO issues (ref, provider, target, incident_id, state) VALUES ($1, $2, $3, $4, $5) RETURNING id`

// insertRequestSQL inserts nothing when a concurrent request took the key first; the caller then rolls back its issue row.
const insertRequestSQL = `INSERT INTO issue_requests (idempotency_key, request_hash, issue_id, title, body, labels, incident_ref)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (idempotency_key) DO NOTHING`

const lookupSQL = `SELECT i.ref, i.state, i.provider, i.target, i.external_id
FROM issues i JOIN issue_requests r ON r.issue_id = i.id
WHERE i.ref = $1`

var errRaced = errors.New("idempotency key taken concurrently")

// PGStore is the Postgres Store.
type PGStore struct{ db issue.Beginner }

// NewPGStore wraps a pool.
func NewPGStore(db issue.Beginner) *PGStore { return &PGStore{db: db} }

// Submit returns the existing issue for a replayed key, or stores a new one, held unless it names no incident or one in
// will_fix; a key race is retried once and then finds the winner.
func (s *PGStore) Submit(ctx context.Context, sub Submission) (Status, Outcome, error) {
	for range 2 {
		st, out, err := s.submit(ctx, sub)
		if !errors.Is(err, errRaced) {
			return st, out, err
		}
	}
	return Status{}, 0, errRaced
}

func (s *PGStore) submit(ctx context.Context, sub Submission) (Status, Outcome, error) {
	var st Status
	var out Outcome
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var hash, ref, state string
		var prov, target, ext *string
		err := tx.QueryRow(ctx, byKeySQL, sub.Key).Scan(&hash, &ref, &state, &prov, &target, &ext)
		switch {
		case err == nil:
			st, out = newStatus(ref, state, prov, target, ext), Duplicate
			if hash != sub.Hash {
				st, out = Status{}, Conflict
			}
			return nil
		case !errors.Is(err, pgx.ErrNoRows):
			return err
		}
		var incidentID *int64
		state = StatePending
		if sub.IncidentRef != "" {
			var id int64
			var willFix bool
			err := tx.QueryRow(ctx, incidentGateSQL, sub.IncidentRef).Scan(&id, &willFix)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnknownIncidentRef
			}
			if err != nil {
				return err
			}
			incidentID = &id
			if !willFix {
				state = StateHeld
			}
		}
		var id int64
		if err := tx.QueryRow(ctx, insertIssueSQL, sub.Ref, sub.Target.Provider, sub.Target.Path, incidentID, state).Scan(&id); err != nil {
			return err
		}
		labels := sub.Labels
		if labels == nil {
			labels = []string{}
		}
		var incidentRef *string
		if sub.IncidentRef != "" {
			incidentRef = &sub.IncidentRef
		}
		tag, err := tx.Exec(ctx, insertRequestSQL, sub.Key, sub.Hash, id, sub.Title, sub.Body, labels, incidentRef)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return errRaced
		}
		t := sub.Target
		st, out = Status{Ref: sub.Ref, State: state, Target: t.String(), Provider: t.Provider, Repo: t.Path}, Accepted
		return nil
	})
	return st, out, err
}

func (s *PGStore) Lookup(ctx context.Context, ref string) (Status, bool, error) {
	var st Status
	found := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var r, state string
		var prov, target, ext *string
		err := tx.QueryRow(ctx, lookupSQL, ref).Scan(&r, &state, &prov, &target, &ext)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		st, found = newStatus(r, state, prov, target, ext), true
		return nil
	})
	return st, found, err
}

// List reads issues newest first; see issue.PGStore.List.
func (s *PGStore) List(ctx context.Context, f issue.ListFilter) ([]issue.Summary, error) {
	return issue.NewPGStore(s.db).List(ctx, f)
}
