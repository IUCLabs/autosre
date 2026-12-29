package incident

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/pgfake"
)

func sampleContent() TranscriptContent {
	return TranscriptContent{Prompt: "investigate inc-1", Output: "disk full; token sk-ant-api03-SECRETSECRET\u202E", Structured: `{"ok":true}`,
		Subtype: "success", StopReason: "end_turn", Model: "claude-opus-5-5", CostUSD: 0.42, Turns: 7, DurationMS: 9000, DurationAPIMS: 8000,
		InputTokens: 100, OutputTokens: 50, CacheReadTokens: 10, CacheCreationTokens: 5, SessionID: "sess-1"}
}

// transcriptRow is how the store reads back what an insert of the scrubbed content wrote.
func transcriptRow(seq int, c TranscriptContent, redactions, size int) []any {
	return []any{seq, c.Prompt, c.Output, c.Structured, c.Error, c.Subtype, c.IsError, c.StopReason, c.Model, c.CostUSD, c.Turns, c.DurationMS,
		c.DurationAPIMS, c.InputTokens, c.OutputTokens, c.CacheReadTokens, c.CacheCreationTokens, c.SessionID, c.Truncated, redactions, size, t0}
}

type transcriptDB struct {
	invDB
	stored   []any
	inserted []any
}

func (d *transcriptDB) handler(sql string, a []any) ([][]any, error) {
	switch sql {
	case insertTranscriptSQL:
		d.inserted = a
		if d.stored != nil {
			return nil, nil
		}
		return [][]any{{t0}}, nil
	case transcriptBySeqSQL:
		if d.stored == nil {
			return nil, nil
		}
		return [][]any{d.stored}, nil
	}
	return d.invDB.handler(sql, a)
}

func newTranscriptDB(d *transcriptDB) *TriageStore {
	d.invDB.inserted = map[string][]any{}
	return NewTriageStore(&pgfake.DB{Handler: d.handler})
}

func TestScrubRedactsAndCounts(t *testing.T) {
	c, n, size := Scrub(sampleContent())
	if n != 1 || !strings.Contains(c.Output, "[redacted:anthropic_key]") || strings.Contains(c.Output, "SECRET") || !strings.HasSuffix(c.Output, `\u{202E}`) {
		t.Fatalf("output = %q (%d)", c.Output, n)
	}
	if size != len(c.Prompt)+len(c.Output)+len(c.Structured) {
		t.Fatalf("bytes = %d", size)
	}
	c, _, _ = Scrub(TranscriptContent{Model: "m\u200b", Error: "Bearer abcdefghijklmnop0123"})
	if c.Model != `m\u{200B}` || c.Error != "Bearer [redacted:bearer]" {
		t.Fatalf("model %q error %q", c.Model, c.Error)
	}
}

func TestAddTranscriptStoresScrubbed(t *testing.T) {
	d := &transcriptDB{invDB: invDB{run: runRow(RunRunning, investigator)}}
	got, created, err := newTranscriptDB(d).AddTranscript(context.Background(), NewTranscript{Ref: testRef, RunID: "inv-1", Seq: 1, Content: sampleContent(), Actor: investigator})
	if err != nil || !created {
		t.Fatalf("add: %v %v", created, err)
	}
	want, n, size := Scrub(sampleContent())
	if got.TranscriptContent != want || got.Redactions != n || got.Bytes != size || got.RunID != "inv-1" || got.Seq != 1 || !got.CreatedAt.Equal(t0) {
		t.Fatalf("transcript = %+v", got)
	}
	if d.inserted[0] != int64(3) || d.inserted[1] != 1 || d.inserted[2] != int64(7) || d.inserted[4] != want.Output || d.inserted[21] != 1 {
		t.Fatalf("insert args = %v", d.inserted)
	}
	if len(d.notes) != 0 {
		t.Fatalf("transcript wrote events %v", d.notes)
	}
}

func TestAddTranscriptRepeat(t *testing.T) {
	c, n, size := Scrub(sampleContent())
	d := &transcriptDB{invDB: invDB{run: runRow(RunRunning, investigator)}, stored: transcriptRow(2, c, n, size)}
	got, created, err := newTranscriptDB(d).AddTranscript(context.Background(), NewTranscript{Ref: testRef, RunID: "inv-1", Seq: 2, Content: sampleContent(), Actor: investigator})
	if err != nil || created || got.TranscriptContent != c || got.Seq != 2 {
		t.Fatalf("identical repeat: %+v %v %v", got, created, err)
	}
	other := sampleContent()
	other.Output = "something else"
	d = &transcriptDB{invDB: invDB{run: runRow(RunRunning, investigator)}, stored: transcriptRow(2, c, n, size)}
	if _, _, err := newTranscriptDB(d).AddTranscript(context.Background(), NewTranscript{Ref: testRef, RunID: "inv-1", Seq: 2, Content: other, Actor: investigator}); !errors.Is(err, ErrTranscriptExists) {
		t.Fatalf("different repeat: %v", err)
	}
}

func TestAddTranscriptRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		run   []any
		ref   string
		seq   int
		actor auth.Actor
		err   error
	}{
		"person":         {runRow(RunRunning, carl), testRef, 1, carl, ErrTranscriptActor},
		"system":         {runRow(RunRunning, investigator), testRef, 1, auth.System, ErrTranscriptActor},
		"seq zero":       {runRow(RunRunning, investigator), testRef, 0, investigator, ErrTranscriptSeq},
		"seq past cap":   {runRow(RunRunning, investigator), testRef, MaxTranscripts + 1, investigator, ErrTranscriptSeq},
		"no run":         {nil, testRef, 1, investigator, ErrRunNotFound},
		"finished":       {runRow(RunSucceeded, investigator), testRef, 1, investigator, ErrRunFinished},
		"failed":         {runRow(RunFailed, investigator), testRef, 1, investigator, ErrRunFinished},
		"other llm":      {runRow(RunRunning, investigator), testRef, 1, auth.Actor{Name: "other", Class: auth.ClassLLM}, ErrRunOwner},
		"no incident":    {runRow(RunRunning, investigator), "inc-00000000000000ff", 1, investigator, ErrNotFound},
		"queued is open": {runRow(RunQueued, investigator), testRef, 1, investigator, nil},
	} {
		d := &transcriptDB{invDB: invDB{run: c.run}}
		_, _, err := newTranscriptDB(d).AddTranscript(context.Background(), NewTranscript{Ref: c.ref, RunID: "inv-1", Seq: c.seq, Content: sampleContent(), Actor: c.actor})
		if !errors.Is(err, c.err) {
			t.Errorf("%s: %v, want %v", name, err, c.err)
		}
		if c.err != nil && d.inserted != nil {
			t.Errorf("%s: inserted %v", name, d.inserted)
		}
	}
}

func TestAddTranscriptHoldsScrubbedTextToTheCaps(t *testing.T) {
	for name, c := range map[string]struct {
		mod   func(*TranscriptContent)
		field string
	}{
		"hidden error":  {func(c *TranscriptContent) { c.Error = strings.Repeat("\x01", MaxTranscriptError) }, "error"},
		"hidden prompt": {func(c *TranscriptContent) { c.Prompt = strings.Repeat("\u200b", MaxTranscriptPrompt/3) }, "prompt"},
		"redacted grew": {func(c *TranscriptContent) { c.Output = strings.Repeat("sk-ant-AAAAAAAA ", MaxTranscriptOutput/16) }, "output"},
		"hidden label":  {func(c *TranscriptContent) { c.Model = strings.Repeat("\u2028", MaxTranscriptLabel) }, "model"},
		"at the caps": {func(c *TranscriptContent) {
			c.Prompt, c.Output, c.Error = strings.Repeat("p", MaxTranscriptPrompt), strings.Repeat("o", MaxTranscriptOutput), strings.Repeat("e", MaxTranscriptError)
		}, ""},
	} {
		content := sampleContent()
		c.mod(&content)
		d := &transcriptDB{invDB: invDB{run: runRow(RunRunning, investigator)}}
		_, _, err := newTranscriptDB(d).AddTranscript(context.Background(), NewTranscript{Ref: testRef, RunID: "inv-1", Seq: 1, Content: content, Actor: investigator})
		var tooBig *TranscriptTooLargeError
		switch {
		case c.field == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.field != "" && (!errors.As(err, &tooBig) || tooBig.Field != c.field || d.inserted != nil):
			t.Errorf("%s: %v, inserted %v", name, err, d.inserted != nil)
		}
	}
}

func TestTranscriptsReadsInSeqOrder(t *testing.T) {
	c, n, size := Scrub(sampleContent())
	db := &pgfake.DB{Handler: func(sql string, a []any) ([][]any, error) {
		switch sql {
		case dbread.ReadOnlySQL, dbread.TimeoutSQL:
			return nil, nil
		case readRunSQL:
			if a[0] != testRef || a[1] != "inv-1" {
				return nil, nil
			}
			return [][]any{{int64(3)}}, nil
		case transcriptsSQL:
			return [][]any{transcriptRow(1, c, n, size), transcriptRow(2, TranscriptContent{Prompt: "p"}, 0, 1)}, nil
		}
		return nil, errors.New("unexpected " + sql)
	}}
	s := NewTriageStore(db)
	got, err := s.Transcripts(context.Background(), testRef, "inv-1")
	if err != nil || len(got) != 2 || got[0].Seq != 1 || got[0].TranscriptContent != c || got[1].Prompt != "p" || got[1].RunID != "inv-1" {
		t.Fatalf("transcripts = %+v %v", got, err)
	}
	if want := []string{"begin", dbread.ReadOnlySQL, dbread.TimeoutSQL, readRunSQL, transcriptsSQL, "commit"}; !reflect.DeepEqual(db.Log(), want) {
		t.Fatalf("log = %q", db.Log())
	}
	if _, err := s.Transcripts(context.Background(), testRef, "inv-2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown run: %v", err)
	}
}
