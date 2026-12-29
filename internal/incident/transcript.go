package incident

import (
	"context"
	"errors"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/redact"
)

// MaxTranscripts bounds the sessions one run may store: seq runs from 1 to MaxTranscripts.
const MaxTranscripts = 10

// Caps on a stored transcript, in bytes of scrubbed text for the session text and characters for the one-line fields.
const (
	MaxTranscriptPrompt     = 512 << 10
	MaxTranscriptOutput     = 256 << 10
	MaxTranscriptStructured = 256 << 10
	MaxTranscriptError      = 16 << 10
	MaxTranscriptLabel      = 200
)

var (
	// ErrTranscriptActor means someone other than an llm wrote a transcript.
	ErrTranscriptActor = errors.New("only an llm actor may write a transcript")
	// ErrTranscriptSeq means seq is outside 1 to MaxTranscripts.
	ErrTranscriptSeq = errors.New("seq is out of range")
	// ErrTranscriptExists means the run already stored a different transcript under that seq.
	ErrTranscriptExists = errors.New("run already has a different transcript with this seq")
)

// TranscriptTooLargeError means a field is over its cap once scrubbed: escaping a hidden character makes it up to eight bytes.
type TranscriptTooLargeError struct {
	Field string
	Max   int
	Unit  string
}

// Reason is the refusal without the field name.
func (e *TranscriptTooLargeError) Reason() string {
	return "must be at most " + strconv.Itoa(e.Max) + " " + e.Unit + " once hidden characters are escaped and credentials redacted"
}

func (e *TranscriptTooLargeError) Error() string { return e.Field + " " + e.Reason() }

// TranscriptContent is what an LLM session left behind, as its investigator reports it.
type TranscriptContent struct {
	Prompt              string  `json:"prompt"`
	Output              string  `json:"output"`
	Structured          string  `json:"structured"`
	Error               string  `json:"error"`
	Subtype             string  `json:"subtype"`
	IsError             bool    `json:"is_error"`
	StopReason          string  `json:"stop_reason"`
	Model               string  `json:"model"`
	CostUSD             float64 `json:"cost_usd"`
	Turns               int     `json:"turns"`
	DurationMS          int64   `json:"duration_ms"`
	DurationAPIMS       int64   `json:"duration_api_ms"`
	InputTokens         int64   `json:"input_tokens"`
	OutputTokens        int64   `json:"output_tokens"`
	CacheReadTokens     int64   `json:"cache_read_tokens"`
	CacheCreationTokens int64   `json:"cache_creation_tokens"`
	SessionID           string  `json:"session_id"`
	// Truncated is the investigator saying it cut the session to fit the caps.
	Truncated bool `json:"truncated"`
}

// Transcript is a stored session: its text scrubbed of credentials, with how many were redacted and the stored size.
type Transcript struct {
	RunID string `json:"run_id"`
	Seq   int    `json:"seq"`
	TranscriptContent
	Redactions int       `json:"redactions"`
	Bytes      int       `json:"bytes"`
	CreatedAt  time.Time `json:"created_at"`
}

// NewTranscript stores session seq of a run.
type NewTranscript struct {
	Ref     string
	RunID   string
	Seq     int
	Content TranscriptContent
	Actor   auth.Actor
}

// Scrub redacts credentials from the text fields and escapes hidden characters in every string, counting the redactions and stored bytes.
func Scrub(c TranscriptContent) (TranscriptContent, int, int) {
	total := 0
	for _, f := range []*string{&c.Prompt, &c.Output, &c.Structured, &c.Error} {
		var n int
		*f, n = redact.Text(*f)
		total += n
	}
	for _, f := range []*string{&c.Subtype, &c.StopReason, &c.Model, &c.SessionID} {
		*f = redact.Escape(*f)
	}
	return c, total, len(c.Prompt) + len(c.Output) + len(c.Structured) + len(c.Error)
}

// CheckScrubbed holds scrubbed content to the caps, so the stored text is never larger than they say.
func CheckScrubbed(c TranscriptContent) error {
	for _, f := range []struct {
		name string
		v    string
		max  int
	}{{"prompt", c.Prompt, MaxTranscriptPrompt}, {"output", c.Output, MaxTranscriptOutput}, {"structured", c.Structured, MaxTranscriptStructured}, {"error", c.Error, MaxTranscriptError}} {
		if len(f.v) > f.max {
			return &TranscriptTooLargeError{Field: f.name, Max: f.max, Unit: "bytes"}
		}
	}
	for _, f := range []struct{ name, v string }{{"subtype", c.Subtype}, {"stop_reason", c.StopReason}, {"model", c.Model}, {"session_id", c.SessionID}} {
		if utf8.RuneCountInString(f.v) > MaxTranscriptLabel {
			return &TranscriptTooLargeError{Field: f.name, Max: MaxTranscriptLabel, Unit: "characters"}
		}
	}
	return nil
}

const transcriptCols = `prompt, output, structured, error, subtype, is_error, stop_reason, model, cost_usd, turns, duration_ms, duration_api_ms,
input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, session_id, truncated, redactions, bytes`

const insertTranscriptSQL = `INSERT INTO run_transcripts (run_pk, seq, incident_id, ` + transcriptCols + `)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)
ON CONFLICT (run_pk, seq) DO NOTHING
RETURNING created_at`

const transcriptBySeqSQL = `SELECT seq, ` + transcriptCols + `, created_at FROM run_transcripts WHERE run_pk = $1 AND seq = $2`

const readRunSQL = `SELECT r.id FROM investigation_runs r JOIN incidents i ON i.id = r.incident_id WHERE i.ref = $1 AND r.run_id = $2`

const transcriptsSQL = `SELECT seq, ` + transcriptCols + `, created_at FROM run_transcripts WHERE run_pk = $1 ORDER BY seq`

func scanTranscript(row pgx.Row, runID string) (Transcript, error) {
	t := Transcript{RunID: runID}
	c := &t.TranscriptContent
	err := row.Scan(&t.Seq, &c.Prompt, &c.Output, &c.Structured, &c.Error, &c.Subtype, &c.IsError, &c.StopReason, &c.Model, &c.CostUSD, &c.Turns,
		&c.DurationMS, &c.DurationAPIMS, &c.InputTokens, &c.OutputTokens, &c.CacheReadTokens, &c.CacheCreationTokens, &c.SessionID, &c.Truncated,
		&t.Redactions, &t.Bytes, &t.CreatedAt)
	t.CreatedAt = t.CreatedAt.UTC()
	return t, err
}

// AddTranscript stores session seq of an open run its llm owner holds, scrubbed first; it writes no event, as the run's own events
// already mark its progress. Repeating a stored transcript returns it with created false; a different one under the same seq is refused.
func (s *TriageStore) AddTranscript(ctx context.Context, n NewTranscript) (Transcript, bool, error) {
	if n.Actor.Class != auth.ClassLLM {
		return Transcript{}, false, ErrTranscriptActor
	}
	if n.Seq < 1 || n.Seq > MaxTranscripts {
		return Transcript{}, false, ErrTranscriptSeq
	}
	c, redactions, size := Scrub(n.Content)
	if err := CheckScrubbed(c); err != nil {
		return Transcript{}, false, err
	}
	out := Transcript{RunID: n.RunID, Seq: n.Seq, TranscriptContent: c, Redactions: redactions, Bytes: size}
	created := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		inc, err := lockIncident(ctx, tx, n.Ref)
		if err != nil {
			return err
		}
		runPK, err := openRun(ctx, tx, inc.id, n.RunID, n.Actor)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, insertTranscriptSQL, runPK, n.Seq, inc.id, c.Prompt, c.Output, c.Structured, c.Error, c.Subtype, c.IsError, c.StopReason,
			c.Model, c.CostUSD, c.Turns, c.DurationMS, c.DurationAPIMS, c.InputTokens, c.OutputTokens, c.CacheReadTokens, c.CacheCreationTokens,
			c.SessionID, c.Truncated, redactions, size).Scan(&out.CreatedAt)
		if err == nil {
			created = true
			out.CreatedAt = out.CreatedAt.UTC()
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		stored, err := scanTranscript(tx.QueryRow(ctx, transcriptBySeqSQL, runPK, n.Seq), n.RunID)
		if err != nil {
			return err
		}
		if stored.TranscriptContent != c {
			return ErrTranscriptExists
		}
		out = stored
		return nil
	})
	if err != nil {
		return Transcript{}, false, err
	}
	return out, created, nil
}

// Transcripts reads a run's stored sessions in seq order from one read-only snapshot; a run with none has an empty list.
func (s *TriageStore) Transcripts(ctx context.Context, ref, runID string) ([]Transcript, error) {
	out := []Transcript{}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		if err := dbread.Begin(ctx, tx); err != nil {
			return err
		}
		var runPK int64
		err := tx.QueryRow(ctx, readRunSQL, ref, runID).Scan(&runPK)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, transcriptsSQL, runPK)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scanTranscript(rows, runID)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
