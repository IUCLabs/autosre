package api

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/pgfake"
)

var sub = Submission{Key: "k1", Hash: "h1", Ref: "iss-0000000000000001", Target: provider.Target{Provider: "github", Path: "o/r"},
	Title: "bug: t", Body: "b", IncidentRef: "inc-00000000000000aa"}

func TestPGStoreSubmitNew(t *testing.T) {
	var reqArgs []any
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		switch sql {
		case refExistsSQL:
			return [][]any{{true}}, nil
		case insertIssueSQL:
			if !reflect.DeepEqual(args, []any{sub.Ref, "github", "o/r"}) {
				t.Errorf("issue args = %v", args)
			}
			return [][]any{{int64(5)}}, nil
		case insertRequestSQL:
			reqArgs = args
			return [][]any{{}}, nil
		}
		return nil, nil
	}}
	st, out, err := NewPGStore(db).Submit(context.Background(), sub)
	if err != nil || out != Accepted || st.Ref != sub.Ref || st.State != "pending" || st.Target != "github:o/r" {
		t.Fatalf("st=%+v out=%v err=%v", st, out, err)
	}
	if ref, _ := reqArgs[6].(*string); ref == nil || *ref != sub.IncidentRef || reqArgs[2] != int64(5) || !reflect.DeepEqual(reqArgs[5], []string{}) {
		t.Fatalf("request args = %v", reqArgs)
	}
	want := []string{"begin", byKeySQL, refExistsSQL, insertIssueSQL, insertRequestSQL, "commit"}
	if got := db.Log(); !reflect.DeepEqual(got, want) {
		t.Fatalf("log = %q", got)
	}
}

func TestPGStoreSubmitReplay(t *testing.T) {
	ext := "42"
	for hash, want := range map[string]Outcome{"h1": Duplicate, "other": Conflict} {
		db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
			if sql == byKeySQL {
				return [][]any{{hash, "iss-0000000000000009", "created", "github", "o/r", ext}}, nil
			}
			t.Errorf("unexpected %q", sql)
			return nil, nil
		}}
		st, out, err := NewPGStore(db).Submit(context.Background(), sub)
		if err != nil || out != want {
			t.Fatalf("hash %s: out=%v err=%v", hash, out, err)
		}
		if want == Duplicate && (st.Ref != "iss-0000000000000009" || st.Number != 42 || st.State != "created") {
			t.Fatalf("duplicate status = %+v", st)
		}
		if want == Conflict && st != (Status{}) {
			t.Fatalf("conflict leaked status %+v", st)
		}
	}
}

func TestPGStoreUnknownIncidentRefRollsBack(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		if sql == refExistsSQL {
			return [][]any{{false}}, nil
		}
		return nil, nil
	}}
	_, _, err := NewPGStore(db).Submit(context.Background(), sub)
	if !errors.Is(err, ErrUnknownIncidentRef) {
		t.Fatalf("err = %v", err)
	}
	if got := db.Log(); got[len(got)-1] != "rollback" {
		t.Fatalf("log = %q", got)
	}
}

// A concurrent request that took the key first makes the insert a no-op; the issue row is rolled back and the winner is returned.
func TestPGStoreKeyRaceFindsWinner(t *testing.T) {
	selects := 0
	db := &pgfake.DB{Handler: func(sql string, _ []any) ([][]any, error) {
		switch sql {
		case byKeySQL:
			selects++
			if selects == 2 {
				return [][]any{{"h1", "iss-0000000000000007", "pending", "github", "o/r", nil}}, nil
			}
		case refExistsSQL:
			return [][]any{{true}}, nil
		case insertIssueSQL:
			return [][]any{{int64(5)}}, nil
		}
		return nil, nil
	}}
	st, out, err := NewPGStore(db).Submit(context.Background(), sub)
	if err != nil || out != Duplicate || st.Ref != "iss-0000000000000007" {
		t.Fatalf("st=%+v out=%v err=%v", st, out, err)
	}
	want := []string{"begin", byKeySQL, refExistsSQL, insertIssueSQL, insertRequestSQL, "rollback", "begin", byKeySQL, "commit"}
	if got := db.Log(); !reflect.DeepEqual(got, want) {
		t.Fatalf("log = %q", got)
	}
}

func TestPGStoreLookup(t *testing.T) {
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		if args[0] == "iss-0000000000000001" {
			return [][]any{{"iss-0000000000000001", "failed", "wiki", "sre/x", nil}}, nil
		}
		return nil, nil
	}}
	s := NewPGStore(db)
	st, found, err := s.Lookup(context.Background(), "iss-0000000000000001")
	if err != nil || !found || st.State != "failed" || st.Target != "wiki:sre/x" || st.Number != 0 {
		t.Fatalf("st=%+v found=%v err=%v", st, found, err)
	}
	if _, found, err := s.Lookup(context.Background(), "iss-0000000000000002"); found || err != nil {
		t.Fatalf("found=%v err=%v", found, err)
	}
}
