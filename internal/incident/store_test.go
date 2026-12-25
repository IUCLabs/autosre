package incident

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/IUCLabs/autosre/internal/pgfake"
)

// A system move must not leave the previous delegated mover's via and subject on the incident.
func TestSystemMovesClearDelegatedMover(t *testing.T) {
	for name, c := range map[string]struct {
		sql, reason string
		move        func(pgState) error
	}{
		"reopen fixed":    {reopenFixedSQL, FixedRefireReason, func(s pgState) error { return s.reopenFixed(context.Background(), 7, FixedRefireReason) }},
		"close duplicate": {closeDuplicateSQL, DuplicateRefireReason, func(s pgState) error { return s.closeDuplicate(context.Background(), 7, DuplicateRefireReason) }},
	} {
		if !strings.Contains(c.sql, "triage_via = NULL, triage_subject = NULL") {
			t.Errorf("%s: SQL keeps triage_via and triage_subject:\n%s", name, c.sql)
		}
		var args []any
		affected := 1
		db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
			if sql != c.sql {
				t.Fatalf("%s: unexpected %s", name, sql)
			}
			args = a
			return make([][]any, affected), nil
		}}
		tx, err := db.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if err := c.move(pgState{tx: tx}); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if want := []any{int64(7), c.reason, "autosre", "system"}; !slices.Equal(args, want) {
			t.Fatalf("%s: args = %v", name, args)
		}
		affected = 0
		if err := c.move(pgState{tx: tx}); err == nil {
			t.Fatalf("%s: no row changed but no error", name)
		}
	}
}
