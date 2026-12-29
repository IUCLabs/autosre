package incident

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
)

func TestIntegrationInvestigation(t *testing.T) {
	srv := newPGServer(t)
	ctx := context.Background()
	llm := auth.Actor{Name: "investigator", Class: auth.ClassLLM}
	person := auth.Actor{Name: "carl", Class: auth.ClassHuman, Via: "wiki", Subject: "sub-carl"}
	start := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)

	t.Run("runs, findings and a recommendation are stored, shown and never move the incident", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s := NewTriageStore(db)
		const ref, other = "inc-0000000000000b01", "inc-0000000000000b02"
		seed(t, db, "fp-a", StateOpen, start, nil, ref)
		seed(t, db, "fp-b", StateOpen, start, nil, other)
		if _, _, err := s.Triage(ctx, Transition{Ref: ref, To: TriageInvestigating, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		for _, st := range []string{RunQueued, RunRunning} {
			if _, changed, err := s.RecordRun(ctx, RunUpdate{Ref: ref, RunID: "inv-1", Status: st, Actor: llm}); err != nil || !changed {
				t.Fatalf("run %s: %v %v", st, changed, err)
			}
		}
		ev := []Evidence{{Type: "logs", Ref: `{app="x"} |= "oom"`}, {Type: "incident", Ref: other}}
		if _, _, err := s.AddFinding(ctx, NewFinding{Ref: ref, RunID: "inv-1", Kind: "cause", Text: "oom kills", Evidence: ev, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.AddFinding(ctx, NewFinding{Ref: ref, Kind: "observation", Text: "canary only", Actor: person}); err != nil {
			t.Fatal(err)
		}
		for _, f := range []NewFinding{{Ref: ref, RunID: "inv-1", Kind: "cause", Text: "oom kills", Evidence: ev, Actor: llm}, {Ref: ref, Kind: "observation", Text: "canary only", Actor: person}} {
			if got, created, err := s.AddFinding(ctx, f); err != nil || created || got.CreatedAt.IsZero() {
				t.Fatalf("repeat %s: %+v %v %v", f.Text, got, created, err)
			}
		}
		ev2 := []Evidence{{Type: "logs", Ref: `{app="x"} |= "oom-killer"`}}
		if got, created, err := s.AddFinding(ctx, NewFinding{Ref: ref, RunID: "inv-1", Kind: "cause", Text: "oom kills", Evidence: ev2, Actor: llm}); err != nil || !created || !reflect.DeepEqual(got.Evidence, ev2) {
			t.Fatalf("same text, other evidence: %+v %v %v", got, created, err)
		}
		if _, _, err := s.AddFinding(ctx, NewFinding{Ref: ref, RunID: "inv-1", Kind: "impact", Text: "x", Actor: person}); !errors.Is(err, ErrRunOwner) {
			t.Fatalf("someone else's run: %v", err)
		}
		before := scalar[string](t, db, `SELECT triage_state || triage_actor FROM incidents WHERE ref = $1`, ref)
		if _, err := s.AddRecommendation(ctx, NewRecommendation{Ref: ref, RunID: "inv-1", State: TriageDuplicate, DuplicateOf: other,
			Rationale: "same node", Confidence: "medium", Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.AddRecommendation(ctx, NewRecommendation{Ref: ref, RunID: "inv-1", State: TriageWillFix, Rationale: "again", Confidence: "low", Actor: llm}); !errors.Is(err, ErrRecommended) {
			t.Fatalf("second recommendation: %v", err)
		}
		if after := scalar[string](t, db, `SELECT triage_state || triage_actor FROM incidents WHERE ref = $1`, ref); after != before {
			t.Fatalf("recommendation moved the incident: %s -> %s", before, after)
		}
		if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: ref, RunID: "inv-1", Status: RunFailed, Error: "budget", Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.AddFinding(ctx, NewFinding{Ref: ref, RunID: "inv-1", Kind: "impact", Text: "late", Actor: llm}); !errors.Is(err, ErrRunFinished) {
			t.Fatalf("finished run: %v", err)
		}
		if _, created, err := s.AddFinding(ctx, NewFinding{Ref: ref, RunID: "inv-1", Kind: "cause", Text: "oom kills", Evidence: ev, Actor: llm}); err != nil || created {
			t.Fatalf("retry after the run finished: %v %v", created, err)
		}

		d, err := s.Get(ctx, ref, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Runs) != 1 || d.Runs[0].Status != RunFailed || d.Runs[0].Error != "budget" {
			t.Fatalf("runs = %+v", d.Runs)
		}
		if len(d.Findings) != 3 || !reflect.DeepEqual(d.Findings[0].Evidence, ev) || d.Findings[1].RunID != "" || d.Findings[1].Via != "wiki" ||
			!reflect.DeepEqual(d.Findings[2].Evidence, ev2) {
			t.Fatalf("findings = %+v", d.Findings)
		}
		if len(d.Recommendations) != 1 || d.Recommendations[0].DuplicateOf != other || d.Recommendations[0].RunID != "inv-1" {
			t.Fatalf("recommendations = %+v", d.Recommendations)
		}
		var kinds []string
		for _, e := range d.Events {
			kinds = append(kinds, e.Kind+":"+e.From+"->"+e.To)
		}
		want := []string{"triage:->new", "triage:new->investigating", "run:investigating->investigating", "run:investigating->investigating",
			"finding:investigating->investigating", "finding:investigating->investigating", "finding:investigating->investigating", "recommendation:investigating->investigating", "run:investigating->investigating"}
		if !reflect.DeepEqual(kinds, want) {
			t.Fatalf("events = %v", kinds)
		}

		if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: ref, RunID: "inv-2", Status: RunRunning, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if r, changed, err := s.RecordRun(ctx, RunUpdate{Ref: ref, RunID: "inv-2", Status: RunFailed, Error: "owner gone", Actor: auth.System}); err != nil || !changed || r.Actor != llm.Name {
			t.Fatalf("system fails an abandoned run: %+v %v %v", r, changed, err)
		}

		if _, _, err := s.Triage(ctx, Transition{Ref: ref, To: TriageDuplicate, Reason: "same node", DuplicateOf: other, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.AddFinding(ctx, NewFinding{Ref: ref, Kind: "observation", Text: "after the move", Actor: person}); err != nil {
			t.Fatal(err)
		}
		cited := scalar[string](t, db, `SELECT e.kind FROM incident_links l JOIN incident_events e ON e.id = l.event_id WHERE l.kind = 'duplicate_of'`)
		if cited != EventTriage {
			t.Fatalf("duplicate link cites a %s event", cited)
		}
	})

	t.Run("a run's transcripts are stored scrubbed, once per seq, and flagged on the run", func(t *testing.T) {
		db := srv.db(t, pollerMigrations...)
		s := NewTriageStore(db)
		const ref = "inc-0000000000000b03"
		seed(t, db, "fp-c", StateOpen, start, nil, ref)
		if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: ref, RunID: "inv-1", Status: RunRunning, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		c := TranscriptContent{Prompt: "investigate", Output: "token ghp_0123456789abcdefghijABCDEF\u202e", Structured: `{"a":1}`, Model: "m",
			CostUSD: 0.125, Turns: 3, DurationMS: 10, InputTokens: 9, SessionID: "s1", Truncated: true}
		got, created, err := s.AddTranscript(ctx, NewTranscript{Ref: ref, RunID: "inv-1", Seq: 1, Content: c, Actor: llm})
		if err != nil || !created || got.Redactions != 1 || got.CreatedAt.IsZero() {
			t.Fatalf("add: %+v %v %v", got, created, err)
		}
		again, created, err := s.AddTranscript(ctx, NewTranscript{Ref: ref, RunID: "inv-1", Seq: 1, Content: c, Actor: llm})
		if err != nil || created || again.TranscriptContent != got.TranscriptContent || !again.CreatedAt.Equal(got.CreatedAt) {
			t.Fatalf("identical repeat: %+v %v %v", again, created, err)
		}
		other := c
		other.Output = "else"
		if _, _, err := s.AddTranscript(ctx, NewTranscript{Ref: ref, RunID: "inv-1", Seq: 1, Content: other, Actor: llm}); !errors.Is(err, ErrTranscriptExists) {
			t.Fatalf("different repeat: %v", err)
		}
		if _, _, err := s.AddTranscript(ctx, NewTranscript{Ref: ref, RunID: "inv-1", Seq: 2, Content: other, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: ref, RunID: "inv-1", Status: RunSucceeded, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.AddTranscript(ctx, NewTranscript{Ref: ref, RunID: "inv-1", Seq: 3, Content: c, Actor: llm}); !errors.Is(err, ErrRunFinished) {
			t.Fatalf("finished run: %v", err)
		}
		ts, err := s.Transcripts(ctx, ref, "inv-1")
		if err != nil || len(ts) != 2 || ts[0].Seq != 1 || ts[1].Output != "else" || !reflect.DeepEqual(ts[0], got) {
			t.Fatalf("transcripts = %+v %v", ts, err)
		}
		if ts[0].Output != "token [redacted:github_token]\\u{202E}" || !ts[0].Truncated || ts[0].CostUSD != 0.125 || ts[0].Bytes != len("investigate")+len(ts[0].Output)+len(`{"a":1}`) {
			t.Fatalf("stored = %+v", ts[0])
		}
		if _, err := s.Transcripts(ctx, ref, "inv-9"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown run: %v", err)
		}
		if _, _, err := s.RecordRun(ctx, RunUpdate{Ref: ref, RunID: "inv-2", Status: RunRunning, Actor: llm}); err != nil {
			t.Fatal(err)
		}
		d, err := s.Get(ctx, ref, nil)
		if err != nil || len(d.Runs) != 2 || !d.Runs[0].HasTranscript || d.Runs[1].HasTranscript {
			t.Fatalf("runs = %+v %v", d.Runs, err)
		}
		if n := scalar[int64](t, db, `SELECT count(*) FROM incident_events e JOIN incidents i ON i.id = e.incident_id WHERE i.ref = $1 AND e.kind = 'run'`, ref); n != 3 {
			t.Fatalf("run events = %d; transcripts must add none", n)
		}
	})
}
