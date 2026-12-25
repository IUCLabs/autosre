package issue

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// States lists every issue row state.
var States = []string{"held", "pending", "created", "failed", "cancelled", "skipped"}

// ValidState reports whether s is an issue row state.
func ValidState(s string) bool { return slices.Contains(States, s) }

// ErrUnknownCursor means the list's before ref names no issue.
var ErrUnknownCursor = errors.New("before names no issue")

// Summary is what a list shows of an issue: its status, rendered title and incident; never its body.
type Summary struct {
	Ref            string     `json:"ref"`
	State          string     `json:"state"`
	Target         string     `json:"target,omitempty"`
	Provider       string     `json:"provider,omitempty"`
	Repo           string     `json:"repo,omitempty"`
	ExternalID     string     `json:"external_id,omitempty"`
	Number         int        `json:"number,omitempty"`
	Title          string     `json:"title"`
	IncidentRef    string     `json:"incident_ref,omitempty"`
	Attempts       int        `json:"attempts"`
	LastErrorStage string     `json:"last_error_stage,omitempty"`
	ClosedAt       *time.Time `json:"closed_at,omitempty"`
	CloseReason    string     `json:"close_reason,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// ListFilter narrows an issue list; zero values filter nothing.
type ListFilter struct {
	States      []string
	IncidentRef string
	Provider    string
	// Closed selects issues the provider reported closed (true) or not (false).
	Closed *bool
	// Before is the ref of the last issue on the previous page.
	Before string
	Limit  int
}

// listSQL shows only API issues, which have a request row; rows of the removed alert path have no title to show.
const listSQL = `SELECT s.ref, s.state, s.provider, s.target, s.external_id, r.title, i.ref, s.attempts, s.last_error_stage,
       s.closed_at, s.close_reason, s.created_at, s.updated_at
FROM issues s
JOIN issue_requests r ON r.issue_id = s.id
LEFT JOIN incidents i ON i.id = s.incident_id
WHERE ($1::text[] IS NULL OR s.state = ANY ($1))
  AND ($2::text IS NULL OR i.ref = $2)
  AND ($3::text IS NULL OR s.provider = $3)
  AND ($4::boolean IS NULL OR (s.closed_at IS NOT NULL) = $4)
  AND ($5::bigint IS NULL OR s.id < $5)
ORDER BY s.id DESC
LIMIT $6`

const issueIDByRefSQL = `SELECT id FROM issues WHERE ref = $1`

func nullText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// List returns issues newest first.
func (s *PGStore) List(ctx context.Context, f ListFilter) ([]Summary, error) {
	var states, closed any
	if len(f.States) > 0 {
		states = f.States
	}
	if f.Closed != nil {
		closed = *f.Closed
	}
	var out []Summary
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		out = []Summary{}
		var before any
		if f.Before != "" {
			var id int64
			err := tx.QueryRow(ctx, issueIDByRefSQL, f.Before).Scan(&id)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUnknownCursor
			}
			if err != nil {
				return err
			}
			before = id
		}
		rows, err := tx.Query(ctx, listSQL, states, nullText(f.IncidentRef), nullText(f.Provider), closed, before, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v Summary
			var prov, target, ext, incident, stage, reason *string
			if err := rows.Scan(&v.Ref, &v.State, &prov, &target, &ext, &v.Title, &incident, &v.Attempts, &stage,
				&v.ClosedAt, &reason, &v.CreatedAt, &v.UpdatedAt); err != nil {
				return err
			}
			if prov != nil && target != nil {
				v.Provider, v.Repo = *prov, *target
				v.Target = provider.Target{Provider: *prov, Path: *target}.String()
			}
			if ext != nil {
				v.ExternalID = *ext
				if n, err := strconv.Atoi(*ext); err == nil {
					v.Number = n
				}
			}
			v.IncidentRef, v.LastErrorStage, v.CloseReason = deref(incident), deref(stage), deref(reason)
			if v.ClosedAt != nil {
				c := v.ClosedAt.UTC()
				v.ClosedAt = &c
			}
			v.CreatedAt, v.UpdatedAt = v.CreatedAt.UTC(), v.UpdatedAt.UTC()
			out = append(out, v)
		}
		return rows.Err()
	})
	return out, err
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
