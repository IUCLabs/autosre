package inbox

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/pgfake"
)

func TestPGStorePutUpsertsBatchInLockOrder(t *testing.T) {
	start := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	var fps []string
	db := &pgfake.DB{Handler: func(sql string, args []any) ([][]any, error) {
		if sql != upsertSQL {
			return nil, errors.New("unexpected statement")
		}
		if len(args) != 9 || args[7] != "webhook" {
			return nil, errors.New("bad args")
		}
		fp := args[0].(string)
		fps = append(fps, fp)
		return [][]any{{fp != "bb"}}, nil
	}}
	alerts := []Alert{
		{Fingerprint: "cc", Status: StatusFiring, StartsAt: start, Raw: []byte(`{}`)},
		{Fingerprint: "aa", Status: StatusFiring, StartsAt: start, Raw: []byte(`{}`)},
		{Fingerprint: "bb", Status: StatusFiring, StartsAt: start, Raw: []byte(`{}`)},
	}
	res, err := NewPGStore(db).Put(context.Background(), SourceWebhook, alerts)
	if err != nil {
		t.Fatal(err)
	}
	if res != (Result{Stored: 2, Duplicate: 1}) {
		t.Fatalf("result = %+v", res)
	}
	if !reflect.DeepEqual(fps, []string{"aa", "bb", "cc"}) {
		t.Fatalf("upsert order = %v, want key order", fps)
	}
	if got := db.Log(); !reflect.DeepEqual(got, []string{"begin", upsertSQL, upsertSQL, upsertSQL, "commit"}) {
		t.Fatalf("log = %q", got)
	}
}

func TestPGStorePutRollsBackOnError(t *testing.T) {
	calls := 0
	db := &pgfake.DB{Handler: func(string, []any) ([][]any, error) {
		calls++
		if calls == 2 {
			return nil, errors.New("deadlock detected")
		}
		return [][]any{{true}}, nil
	}}
	start := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	alerts := []Alert{
		{Fingerprint: "aa", Status: StatusFiring, StartsAt: start},
		{Fingerprint: "bb", Status: StatusFiring, StartsAt: start},
	}
	res, err := NewPGStore(db).Put(context.Background(), SourcePoll, alerts)
	if err == nil || res != (Result{}) {
		t.Fatalf("res=%+v err=%v, want zero result and error", res, err)
	}
	if got := db.Log(); got[len(got)-1] != "rollback" {
		t.Fatalf("log = %q, want rollback last", got)
	}
}

func TestPGStorePutEmptyBatchSkipsDatabase(t *testing.T) {
	db := &pgfake.DB{BeginErr: errors.New("must not begin")}
	if _, err := NewPGStore(db).Put(context.Background(), SourcePoll, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPGStorePutBeginFailure(t *testing.T) {
	db := &pgfake.DB{BeginErr: errors.New("pool closed")}
	if _, err := NewPGStore(db).Put(context.Background(), SourcePoll, []Alert{{Fingerprint: "aa"}}); err == nil {
		t.Fatal("want error")
	}
}
