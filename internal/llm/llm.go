// Package llm runs a headless Claude Code command and returns its answer as JSON validated against a schema.
package llm

import (
	"context"
	"encoding/json"
	"errors"
)

// Runner asks the model one question and returns its answer only once it matches Request.Schema.
type Runner interface {
	Run(ctx context.Context, req Request) (json.RawMessage, Session, error)
}

// Request is one model call; Prompt carries untrusted evidence, so nothing in it is trusted to shape the result.
type Request struct {
	Prompt string
	// Schema is the JSON Schema the answer must match; see CompileSchema for the supported subset.
	Schema json.RawMessage
	// PersonaFile is an absolute path whose contents are appended to the system prompt; empty means none.
	PersonaFile string
}

// Usage is what the command reported about the run; zero values mean it did not say.
type Usage struct {
	CostUSD    float64
	Turns      int
	DurationMS int64
	SessionID  string
	Subtype    string
}

// Session is everything the command's result envelope reported, kept so a run can be reviewed later; Run returns it
// whenever an envelope was read, including on failure. Zero values mean the envelope did not say.
type Session struct {
	Usage
	// Result is the envelope's final text; Structured is its structured_output JSON as sent, empty when absent.
	Result     string
	Structured string
	IsError    bool
	Errors     []string
	StopReason string
	// Model is the configured model, empty for the command's default; Models are the models the run used, sorted.
	Model                    string
	Models                   []string
	DurationAPIMS            int64
	InputTokens              int64
	OutputTokens             int64
	CacheReadInputTokens     int64
	CacheCreationInputTokens int64
}

var (
	ErrInvalidRequest = errors.New("llm: invalid request")
	ErrInvalidSchema  = errors.New("llm: invalid schema")
	ErrTimeout        = errors.New("llm: command timed out")
	ErrCommand        = errors.New("llm: command failed")
	ErrOutputTooLarge = errors.New("llm: command output too large")
	ErrInvalidOutput  = errors.New("llm: invalid command output")
	ErrModel          = errors.New("llm: model reported an error")
	ErrOverBudget     = errors.New("llm: over budget")
	ErrMaxTurns       = errors.New("llm: turn limit reached")
	ErrSchemaMismatch = errors.New("llm: answer does not match schema")
)
