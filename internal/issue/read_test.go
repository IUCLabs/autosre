package issue

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/pgfake"
)

func TestPGStoreList(t *testing.T) {
	var args []any
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.FixedZone("x", 3600))
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		switch sql {
		case dbread.ReadOnlySQL, dbread.TimeoutSQL:
			return nil, nil
		case issueIDByRefSQL:
			return [][]any{{int64(40)}}, nil
		case listSQL:
			args = a
			return [][]any{
				{"iss-0000000000000002", "created", "github", "o/r", "12", "bug: a", "inc-00000000000000aa", 1, nil, at, "completed", at, at},
				{"iss-0000000000000001", "held", "wiki", "sre/tasks", nil, "feat: b", nil, 0, "create", nil, nil, at, at},
			}, nil
		}
		t.Fatalf("unexpected %s", sql)
		return nil, nil
	}}
	closed := true
	got, err := NewPGStore(db).List(context.Background(), ListFilter{States: []string{"created"}, IncidentRef: "inc-00000000000000aa",
		Provider: "github", Closed: &closed, Before: "iss-0000000000000009", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	utc := at.UTC()
	want := []Summary{
		{Ref: "iss-0000000000000002", State: "created", Target: "github:o/r", Provider: "github", Repo: "o/r", ExternalID: "12", Number: 12,
			Title: "bug: a", IncidentRef: "inc-00000000000000aa", Attempts: 1, ClosedAt: &utc, CloseReason: "completed", CreatedAt: utc, UpdatedAt: utc},
		{Ref: "iss-0000000000000001", State: "held", Target: "wiki:sre/tasks", Provider: "wiki", Repo: "sre/tasks", Title: "feat: b",
			LastErrorStage: "create", CreatedAt: utc, UpdatedAt: utc},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("list = %+v", got)
	}
	if !reflect.DeepEqual(args, []any{[]string{"created"}, "inc-00000000000000aa", "github", true, int64(40), 2}) {
		t.Fatalf("args = %v", args)
	}
}

// Unset filters are SQL NULLs, so they filter nothing, and an empty result is an empty list, not null.
func TestPGStoreListNoFilters(t *testing.T) {
	var args []any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		switch sql {
		case dbread.ReadOnlySQL, dbread.TimeoutSQL:
			return nil, nil
		case listSQL:
			args = a
			return nil, nil
		}
		t.Fatalf("unexpected %s", sql)
		return nil, nil
	}}
	got, err := NewPGStore(db).List(context.Background(), ListFilter{Limit: 100})
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("list = %#v %v", got, err)
	}
	if !reflect.DeepEqual(args, []any{nil, nil, nil, nil, nil, 100}) {
		t.Fatalf("args = %v", args)
	}
	if want := []string{"begin", dbread.ReadOnlySQL, dbread.TimeoutSQL, listSQL, "commit"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
}

func TestPGStoreListUnknownCursor(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		if sql != issueIDByRefSQL && sql != dbread.ReadOnlySQL && sql != dbread.TimeoutSQL {
			t.Fatalf("listed after an unknown cursor: %s", sql)
		}
		return nil, nil
	}}
	if _, err := NewPGStore(db).List(context.Background(), ListFilter{Before: "iss-0000000000000009", Limit: 10}); !errors.Is(err, ErrUnknownCursor) {
		t.Fatalf("err = %v", err)
	}
}

// The list never returns a body and never takes a lock or writes.
func TestListSQLIsAPlainRead(t *testing.T) {
	for _, bad := range []string{"r.body", "FOR UPDATE", "FOR SHARE", "UPDATE ", "INSERT "} {
		if strings.Contains(listSQL, bad) {
			t.Errorf("listSQL contains %q", bad)
		}
	}
	for _, s := range States {
		if !ValidState(s) {
			t.Errorf("state %s is not valid", s)
		}
	}
	if ValidState("open") {
		t.Error("open is not an issue state")
	}
	if ValidState("skipped") {
		t.Error("skipped rows have no request, so the list can never show one")
	}
}
