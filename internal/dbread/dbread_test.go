package dbread

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/IUCLabs/autosre/internal/pgfake"
)

// A read past the cap waits for a slot and gives up with ErrBusy at its deadline, so reads never hold more connections than slots.
func TestGateCapsConcurrentReads(t *testing.T) {
	g := NewGate(2, 50*time.Millisecond)
	ctx1, done1, err := g.Enter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, done2, err := g.Enter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if dl, ok := ctx1.Deadline(); !ok || time.Until(dl) > 50*time.Millisecond {
		t.Fatalf("read context deadline = %v %v", dl, ok)
	}
	start := time.Now()
	if _, _, err := g.Enter(context.Background()); !errors.Is(err, ErrBusy) {
		t.Fatalf("third read: %v", err)
	}
	if waited := time.Since(start); waited < 40*time.Millisecond {
		t.Fatalf("third read gave up after %v instead of waiting for its deadline", waited)
	}
	go func() {
		time.Sleep(10 * time.Millisecond)
		done1()
	}()
	_, done3, err := g.Enter(context.Background())
	if err != nil {
		t.Fatalf("a freed slot was not handed on: %v", err)
	}
	done2()
	done3()
	if ctx1.Err() == nil {
		t.Fatal("done did not cancel the read context")
	}
}

func TestGateHonoursCallerCancel(t *testing.T) {
	g := NewGate(1, time.Minute)
	_, done, _ := g.Enter(context.Background())
	defer done()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := g.Enter(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
}

func TestGateDefaults(t *testing.T) {
	g := NewGate(0, 0)
	if cap(g.slots) != DefaultSlots || g.timeout != DefaultTimeout {
		t.Fatalf("gate = %d %v", cap(g.slots), g.timeout)
	}
}

// Begin makes the transaction read-only first, then bounds every statement by what is left of the deadline.
func TestBeginSetsReadOnlyAndStatementTimeout(t *testing.T) {
	var timeout any
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		if sql == TimeoutSQL {
			timeout = a[0]
		}
		return nil, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := Begin(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"begin", ReadOnlySQL, TimeoutSQL}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
	if ms, err := strconv.Atoi(timeout.(string)); err != nil || ms <= 2000 || ms > 3000 {
		t.Fatalf("statement_timeout = %v", timeout)
	}
}

func TestStatementTimeout(t *testing.T) {
	if got := StatementTimeout(context.Background()); got != DefaultTimeout {
		t.Fatalf("no deadline: %v", got)
	}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if got := StatementTimeout(ctx); got != time.Millisecond {
		t.Fatalf("past deadline: %v", got)
	}
}

func TestTimedOut(t *testing.T) {
	for err, want := range map[error]bool{
		ErrBusy: true,
		fmt.Errorf("x: %w", context.DeadlineExceeded): true,
		&pgconn.PgError{Code: "57014"}:                true,
		&pgconn.PgError{Code: "23505"}:                false,
		errors.New("db down"):                         false,
	} {
		if TimedOut(err) != want {
			t.Errorf("%v: %v", err, !want)
		}
	}
	if TimedOut(nil) {
		t.Error("nil")
	}
}
