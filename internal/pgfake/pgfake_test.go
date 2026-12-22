package pgfake

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestScanMatchesPgxNullAndPointerSemantics(t *testing.T) {
	ts := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	db := &DB{Handler: func(string, []any) ([][]any, error) {
		return [][]any{{int64(1), ts, nil, "x"}}, nil
	}}
	tx, _ := db.Begin(context.Background())
	var (
		id  int64
		at  *time.Time
		end = &ts
		s   string
	)
	if err := tx.QueryRow(context.Background(), "q").Scan(&id, &at, &end, &s); err != nil {
		t.Fatal(err)
	}
	if id != 1 || at == nil || !at.Equal(ts) || end != nil || s != "x" {
		t.Fatalf("id=%d at=%v end=%v s=%q", id, at, end, s)
	}
	if err := tx.QueryRow(context.Background(), "q").Scan(&id); err == nil {
		t.Fatal("column count mismatch not reported")
	}
}

func TestEmptyRowIsErrNoRows(t *testing.T) {
	db := &DB{}
	tx, _ := db.Begin(context.Background())
	var id int64
	if err := tx.QueryRow(context.Background(), "q").Scan(&id); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("err = %v", err)
	}
}

func TestLifecycleLog(t *testing.T) {
	db := &DB{}
	ctx := context.Background()
	tx, _ := db.Begin(ctx)
	sp, _ := tx.Begin(ctx)
	_ = sp.Rollback(ctx)
	if err := sp.Commit(ctx); !errors.Is(err, pgx.ErrTxClosed) {
		t.Fatalf("closed savepoint commit err = %v", err)
	}
	_ = tx.Commit(ctx)
	got := db.Log()
	want := []string{"begin", "savepoint", "rollback to savepoint", "commit"}
	if len(got) != len(want) {
		t.Fatalf("log = %q", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("log = %q, want %q", got, want)
		}
	}
}
