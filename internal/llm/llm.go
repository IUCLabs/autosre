// Package llm runs a headless Claude Code command and returns its answer as JSON validated against a schema.
package llm

import (
	"context"
	"encoding/json"
	"errors"
)

// Runner asks the model one question and returns its answer only once it matches Request.Schema.
type Runner interface {
	Run(ctx context.Context, req Request) (json.RawMessage, Usage, error)
}

// Request is one model call; Prompt carries untrusted evidence, so nothing in it is trusted to shape the result.
type Request struct {
	Prompt string
	// Schema is the JSON Schema the answer must match; see CompileSchema for the supported subset.
	Schema json.RawMessage
}

// Usage is what the command reported about the run; zero values mean it did not say.
type Usage struct {
	CostUSD    float64
	Turns      int
	DurationMS int64
	SessionID  string
	Subtype    string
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
