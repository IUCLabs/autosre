package inbox

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/migrations"
)

// fakeStore models the inbox_key upsert: a new key inserts, a known key only bumps the count.
type fakeStore struct {
	mu   sync.Mutex
	err  error
	rows map[Key]int
	srcs map[Key]Source
	puts int
}

func newFakeStore() *fakeStore {
	return &fakeStore{rows: map[Key]int{}, srcs: map[Key]Source{}}
}

func (f *fakeStore) Put(_ context.Context, src Source, alerts []Alert) (Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts++
	if f.err != nil {
		return Result{}, f.err
	}
	var res Result
	for _, a := range alerts {
		k := a.Key()
		if _, ok := f.rows[k]; ok {
			res.Duplicate++
		} else {
			res.Stored++
			f.srcs[k] = src
		}
		f.rows[k]++
	}
	return res, nil
}

func (f *fakeStore) len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.rows)
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newMetrics() (*Metrics, *prometheus.Registry) {
	reg := prometheus.NewRegistry()
	return NewMetrics(reg), reg
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeyRepeatVersusRefire(t *testing.T) {
	start := time.Date(2026, 12, 21, 10, 15, 30, 123456789, time.UTC)
	base := Alert{Fingerprint: "3f6c2a1b9e8d7c60", Status: StatusFiring, StartsAt: start}

	repeat := base
	repeat.StartsAt = start.Truncate(time.Millisecond).In(time.FixedZone("AEDT", 11*3600))
	end := start.Add(time.Hour)
	repeat.EndsAt = &end
	if base.Key() != repeat.Key() {
		t.Fatalf("repeat (v2 millisecond time, other zone, new endsAt) got a new key: %+v vs %+v", base.Key(), repeat.Key())
	}

	resolved := base
	resolved.Status = StatusResolved
	if base.Key() == resolved.Key() {
		t.Fatal("resolve of the same episode must be its own row")
	}

	refire := base
	refire.StartsAt = start.Add(2 * time.Hour)
	if base.Key() == refire.Key() {
		t.Fatal("refire after resolve must be a new row")
	}

	other := base
	other.Fingerprint = "0011223344556677"
	if base.Key() == other.Key() {
		t.Fatal("different label sets must not collide")
	}
}

func TestFakeStoreIdempotency(t *testing.T) {
	m, _ := newMetrics()
	s := newFakeStore()
	start := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	firing := Alert{Fingerprint: "aa", Status: StatusFiring, StartsAt: start}
	ctx := context.Background()

	steps := []struct {
		name  string
		src   Source
		alert Alert
		want  Result
	}{
		{"first fire", SourceWebhook, firing, Result{Stored: 1}},
		{"repeat notification", SourceWebhook, firing, Result{Duplicate: 1}},
		{"same episode via poll", SourcePoll, firing, Result{Duplicate: 1}},
		{"resolve", SourceWebhook, Alert{Fingerprint: "aa", Status: StatusResolved, StartsAt: start}, Result{Stored: 1}},
		{"resolve repeat", SourceWebhook, Alert{Fingerprint: "aa", Status: StatusResolved, StartsAt: start}, Result{Duplicate: 1}},
		{"refire", SourcePoll, Alert{Fingerprint: "aa", Status: StatusFiring, StartsAt: start.Add(time.Hour)}, Result{Stored: 1}},
	}
	for _, st := range steps {
		got, err := m.put(ctx, s, st.src, []Alert{st.alert})
		if err != nil {
			t.Fatal(err)
		}
		if got != st.want {
			t.Fatalf("%s: got %+v, want %+v", st.name, got, st.want)
		}
	}
	if s.len() != 3 {
		t.Fatalf("rows = %d, want 3 (fire, resolve, refire)", s.len())
	}
	if got := testutil.ToFloat64(m.duplicate.WithLabelValues("webhook")); got != 2 {
		t.Fatalf("webhook duplicates = %v, want 2", got)
	}
	if got := testutil.ToFloat64(m.stored.WithLabelValues("poll")); got != 1 {
		t.Fatalf("poll stored = %v, want 1", got)
	}
}

func TestPutCountsReceivedOnStoreError(t *testing.T) {
	m, _ := newMetrics()
	s := newFakeStore()
	s.err = errors.New("down")
	if _, err := m.put(context.Background(), s, SourcePoll, []Alert{{}, {}}); err == nil {
		t.Fatal("want error")
	}
	if testutil.ToFloat64(m.received.WithLabelValues("poll")) != 2 || testutil.ToFloat64(m.storeErrors.WithLabelValues("poll")) != 1 {
		t.Fatal("received/store error counters not updated")
	}
}

// The upsert's conflict target and the migration's unique constraint must name the same key.
func TestUpsertMatchesMigrationKey(t *testing.T) {
	body, err := migrations.FS.ReadFile("0002_inbox.sql")
	if err != nil {
		t.Fatal(err)
	}
	const key = "(fingerprint, status, starts_at)"
	if !strings.Contains(string(body), "CONSTRAINT inbox_key UNIQUE "+key) {
		t.Fatalf("0002_inbox.sql lacks UNIQUE %s", key)
	}
	if !strings.Contains(upsertSQL, "ON CONFLICT "+key+" DO UPDATE") {
		t.Fatalf("upsertSQL conflict target is not %s", key)
	}
	for _, col := range []string{"fingerprint", "status", "starts_at", "ends_at", "labels", "annotations", "generator_url", "source", "raw", "first_seen", "last_seen", "seen_count"} {
		if !strings.Contains(string(body), "\n    "+col+" ") {
			t.Errorf("migration lacks column %s", col)
		}
	}
	if strings.Contains(upsertSQL, "first_seen =") || strings.Contains(upsertSQL, "source =") {
		t.Error("a repeat must not overwrite first_seen or the first source")
	}
}

func TestUpsertArgsUseNormalisedKey(t *testing.T) {
	start := time.Date(2026, 12, 21, 10, 15, 30, 123456789, time.FixedZone("AEDT", 11*3600))
	a := Alert{Fingerprint: "ab", Status: StatusFiring, StartsAt: start, Raw: []byte(`{}`)}
	args := upsertArgs(SourcePoll, a)
	if len(args) != strings.Count(upsertSQL, "$") {
		t.Fatalf("%d args for %d placeholders", len(args), strings.Count(upsertSQL, "$"))
	}
	if got := args[2].(time.Time); !got.Equal(start.Truncate(time.Millisecond)) || got.Location() != time.UTC {
		t.Fatalf("starts_at arg = %v", got)
	}
	if args[3] != nil {
		t.Fatalf("zero endsAt must be NULL, got %v", args[3])
	}
	if args[7] != "poll" {
		t.Fatalf("source arg = %v", args[7])
	}
}
