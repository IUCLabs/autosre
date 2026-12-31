package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxPromptBytes stays under Claude Code's 10MB cap on piped stdin.
	MaxPromptBytes = 8 << 20
	// DefaultMaxOutputBytes bounds what a runaway command can make autosre buffer.
	DefaultMaxOutputBytes = 4 << 20
	// waitDelay is how long Wait waits for the killed group to release its pipes.
	waitDelay = 2 * time.Second
	// childEnvDenyPrefix keeps autosre's own secrets (API tokens, GitHub key, database) out of the model's environment; the agent
	// also calls HideSecrets, so a model shell running as the same user cannot read them from the parent's /proc/<pid>/environ.
	childEnvDenyPrefix = "AUTOSRE_"
)

// DefaultCommand is the headless Claude Code invocation; in a pod it is wrapped as `ccproxy key exec -- claude ...`
// so the proxy, not autosre, supplies the credentials. The runner appends HardeningFlags and the per-call flags.
var DefaultCommand = []string{"claude", "-p", "--output-format", "json"}

// HardeningFlags strip the child of built-in tools, MCP servers, user/project/local settings (hooks, CLAUDE.md) and
// saved sessions, so an injected prompt has nothing to read secrets with. They apply when Exec.Tools is empty.
var HardeningFlags = []string{
	"--tools", "",
	"--strict-mcp-config",
	"--setting-sources", "",
	"--permission-mode", "dontAsk",
	"--no-session-persistence",
}

// ToolFlags are the flags for a run with built-in tools: no MCP servers, settings or saved sessions, and bypassPermissions
// so a headless run never stops for an approval nobody can give. The --tools value follows them.
var ToolFlags = []string{
	"--strict-mcp-config",
	"--setting-sources", "",
	"--permission-mode", "bypassPermissions",
	"--no-session-persistence",
}

// sandboxEnv is set for runs with tools, for when the child runs as root, where Claude Code may refuse bypassPermissions.
const sandboxEnv = "IS_SANDBOX=1"

// Exec runs Command, which must pass ValidateCommand, with the prompt on stdin, in a fresh empty working directory,
// and appends HardeningFlags (or --tools and ToolFlags when Tools is set), --append-system-prompt-file when the request has a persona, --model, --max-turns, --max-budget-usd and --json-schema.
type Exec struct {
	Command []string
	Model   string
	Timeout time.Duration
	// MaxTurns and MaxBudgetUSD cap the run when positive; 0 leaves it bounded by Timeout alone.
	MaxTurns       int
	MaxBudgetUSD   float64
	MaxOutputBytes int64
	// Tools is the --tools value: empty runs with no tools under HardeningFlags; "default" or tool names enable them.
	Tools string
	// Env replaces the process environment when non-nil; AUTOSRE_* variables are dropped from either.
	Env []string
	// TempDir is where the per-call working directory is made; empty means os.TempDir().
	TempDir string
}

// envelope is the `claude -p --output-format json` result message (the Agent SDK's SDKResultMessage).
type envelope struct {
	Type             string          `json:"type"`
	Subtype          string          `json:"subtype"`
	IsError          *bool           `json:"is_error"`
	Result           string          `json:"result"`
	StructuredOutput json.RawMessage `json:"structured_output"`
	TotalCostUSD     float64         `json:"total_cost_usd"`
	NumTurns         int             `json:"num_turns"`
	DurationMS       int64           `json:"duration_ms"`
	SessionID        string          `json:"session_id"`
	Errors           []string        `json:"errors"`
	// The fields below only feed Session, so they stay raw: an unexpected shape never rejects the envelope.
	DurationAPIMS json.RawMessage `json:"duration_api_ms"`
	StopReason    json.RawMessage `json:"stop_reason"`
	Usage         json.RawMessage `json:"usage"`
	ModelUsage    json.RawMessage `json:"modelUsage"`
}

// Run executes one model call and returns the answer only if every check passes.
func (e *Exec) Run(ctx context.Context, req Request) (json.RawMessage, Session, error) {
	if err := ValidateCommand(e.Command); err != nil {
		return nil, Session{}, fmt.Errorf("%w: command: %v", ErrInvalidRequest, err)
	}
	if err := ValidateModel(e.Model); err != nil {
		return nil, Session{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if e.Timeout <= 0 || e.MaxTurns < 0 || !(e.MaxBudgetUSD >= 0) || math.IsInf(e.MaxBudgetUSD, 1) {
		return nil, Session{}, fmt.Errorf("%w: timeout must be positive, max turns and max budget 0 (no cap) or positive", ErrInvalidRequest)
	}
	if strings.TrimSpace(req.Prompt) == "" || len(req.Prompt) > MaxPromptBytes {
		return nil, Session{}, fmt.Errorf("%w: prompt must be 1 to %d bytes", ErrInvalidRequest, MaxPromptBytes)
	}
	if err := ValidateTools(e.Tools); err != nil {
		return nil, Session{}, fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if req.PersonaFile != "" && (!filepath.IsAbs(req.PersonaFile) || strings.ContainsRune(req.PersonaFile, 0)) {
		return nil, Session{}, fmt.Errorf("%w: persona file must be an absolute path", ErrInvalidRequest)
	}
	schema, err := CompileSchema(req.Schema)
	if err != nil {
		return nil, Session{}, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, req.Schema); err != nil {
		return nil, Session{}, fmt.Errorf("%w: %v", ErrInvalidSchema, err)
	}

	stdout, exitErr, err := e.exec(ctx, e.args(compact.String(), req.PersonaFile), req.Prompt)
	if err != nil {
		return nil, Session{}, err
	}
	env, perr := parseEnvelope(stdout)
	if perr != nil {
		if exitErr != nil {
			return nil, Session{}, fmt.Errorf("%w: %s", ErrCommand, exitStatus(exitErr))
		}
		return nil, Session{}, perr
	}
	usage := e.session(env)
	if err := e.checkEnvelope(env); err != nil {
		return nil, usage, err
	}
	if exitErr != nil {
		return nil, usage, fmt.Errorf("%w: %s after a success result", ErrCommand, exitStatus(exitErr))
	}
	answer, err := answerJSON(env)
	if err != nil {
		return nil, usage, err
	}
	if err := schema.Validate(answer); err != nil {
		return nil, usage, err
	}
	var out bytes.Buffer
	if err := json.Compact(&out, answer); err != nil {
		return nil, usage, fmt.Errorf("%w: %v", ErrInvalidOutput, err)
	}
	return out.Bytes(), usage, nil
}

// session copies what the envelope reported; optional fields of the wrong shape are left zero.
func (e *Exec) session(env envelope) Session {
	s := Session{
		Usage:      Usage{CostUSD: env.TotalCostUSD, Turns: env.NumTurns, DurationMS: env.DurationMS, SessionID: env.SessionID, Subtype: env.Subtype},
		Result:     env.Result,
		IsError:    *env.IsError,
		Errors:     env.Errors,
		Model:      e.Model,
		Structured: string(bytes.TrimSpace(env.StructuredOutput)),
	}
	if s.Structured == "null" {
		s.Structured = ""
	}
	lenient(env.StopReason, &s.StopReason)
	lenient(env.DurationAPIMS, &s.DurationAPIMS)
	var u struct {
		InputTokens              int64 `json:"input_tokens"`
		OutputTokens             int64 `json:"output_tokens"`
		CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
		CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	}
	lenient(env.Usage, &u)
	s.InputTokens, s.OutputTokens = u.InputTokens, u.OutputTokens
	s.CacheReadInputTokens, s.CacheCreationInputTokens = u.CacheReadInputTokens, u.CacheCreationInputTokens
	var models map[string]json.RawMessage
	lenient(env.ModelUsage, &models)
	for m := range models {
		s.Models = append(s.Models, m)
	}
	slices.Sort(s.Models)
	return s
}

// lenient decodes raw into v, leaving v unchanged when raw is missing or of another shape.
func lenient[T any](raw json.RawMessage, v *T) {
	var tmp T
	if len(raw) > 0 && json.Unmarshal(raw, &tmp) == nil {
		*v = tmp
	}
}

func (e *Exec) args(schema, personaFile string) []string {
	args := slices.Clone(e.Command[1:])
	if e.Tools == "" {
		args = append(args, HardeningFlags...)
	} else {
		args = append(append(args, "--tools", e.Tools), ToolFlags...)
	}
	if personaFile != "" {
		args = append(args, "--append-system-prompt-file", personaFile)
	}
	if e.Model != "" {
		args = append(args, "--model", e.Model)
	}
	if e.MaxTurns > 0 {
		args = append(args, "--max-turns", strconv.Itoa(e.MaxTurns))
	}
	if e.MaxBudgetUSD > 0 {
		args = append(args, "--max-budget-usd", strconv.FormatFloat(e.MaxBudgetUSD, 'f', -1, 64))
	}
	return append(args, "--json-schema", schema)
}

// exec returns stdout and the command's exit error separately, so a JSON error result on a non-zero exit still reads.
func (e *Exec) exec(ctx context.Context, args []string, prompt string) ([]byte, error, error) {
	runCtx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	dir, err := os.MkdirTemp(e.TempDir, "autosre-llm-")
	if err != nil {
		return nil, nil, fmt.Errorf("%w: working directory: %v", ErrCommand, err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cmd := exec.CommandContext(runCtx, e.Command[0], args...)
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(prompt)
	limit := e.MaxOutputBytes
	if limit <= 0 {
		limit = DefaultMaxOutputBytes
	}
	stdout := &capWriter{max: limit}
	cmd.Stdout = stdout
	// A nil Stderr is /dev/null: no pipe for a lingering grandchild to hold, and stderr never reaches an error.
	env := e.Env
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = childEnv(env, e.Tools != "")
	setProcessGroup(cmd)
	cmd.Cancel = func() error { return killProcessGroup(cmd) }
	cmd.WaitDelay = waitDelay

	runErr := cmd.Run()
	// Background descendants of a child that exited normally would otherwise keep running and spending.
	_ = killProcessGroup(cmd)
	switch {
	case errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
		return nil, nil, fmt.Errorf("%w after %s", ErrTimeout, e.Timeout)
	case ctx.Err() != nil:
		return nil, nil, ctx.Err()
	case stdout.over:
		return nil, nil, fmt.Errorf("%w: more than %d bytes", ErrOutputTooLarge, limit)
	}
	var ee *exec.ExitError
	if runErr != nil && !errors.As(runErr, &ee) {
		return nil, nil, fmt.Errorf("%w: %v", ErrCommand, runErr)
	}
	if ee != nil {
		return stdout.buf.Bytes(), ee, nil
	}
	return stdout.buf.Bytes(), nil, nil
}

func exitStatus(err error) string {
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("exit status %d", ee.ExitCode())
	}
	return "failed"
}

// childEnv drops AUTOSRE_* and, when tools are on, sets IS_SANDBOX=1 in place of any inherited value.
func childEnv(environ []string, tools bool) []string {
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, childEnvDenyPrefix) || (tools && strings.HasPrefix(kv, "IS_SANDBOX=")) {
			continue
		}
		out = append(out, kv)
	}
	if tools {
		out = append(out, sandboxEnv)
	}
	return out
}

func (e *Exec) checkEnvelope(env envelope) error {
	switch env.Subtype {
	case "success":
	case "error_max_budget_usd":
		return fmt.Errorf("%w: command stopped at $%.4f", ErrOverBudget, env.TotalCostUSD)
	case "error_max_turns":
		return fmt.Errorf("%w: command stopped after %d turns", ErrMaxTurns, env.NumTurns)
	default:
		return fmt.Errorf("%w: result subtype %q%s", ErrModel, clip(env.Subtype), firstError(env.Errors))
	}
	if *env.IsError {
		return fmt.Errorf("%w: is_error set", ErrModel)
	}
	// The command's own cap can overshoot, so the reported total is checked again here.
	if env.TotalCostUSD < 0 || (e.MaxBudgetUSD > 0 && env.TotalCostUSD > e.MaxBudgetUSD) {
		return fmt.Errorf("%w: reported $%.4f, limit $%.4f", ErrOverBudget, env.TotalCostUSD, e.MaxBudgetUSD)
	}
	if e.MaxTurns > 0 && env.NumTurns > e.MaxTurns {
		return fmt.Errorf("%w: reported %d turns, limit %d", ErrMaxTurns, env.NumTurns, e.MaxTurns)
	}
	return nil
}

func firstError(errs []string) string {
	if len(errs) == 0 {
		return ""
	}
	s := strings.ToValidUTF8(errs[0], "")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return ": " + strconv.Quote(s)
}

// parseEnvelope accepts stdout that is the result object alone or, tolerating stray lines, has it as one line.
func parseEnvelope(b []byte) (envelope, error) {
	if env, ok := decodeEnvelope(bytes.TrimSpace(b)); ok {
		return env, nil
	}
	lines := bytes.Split(b, []byte("\n"))
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) > 0 && line[0] == '{' {
			if env, ok := decodeEnvelope(line); ok {
				return env, nil
			}
		}
	}
	return envelope{}, fmt.Errorf("%w: no result object in %d bytes of output", ErrInvalidOutput, len(b))
}

func decodeEnvelope(b []byte) (envelope, bool) {
	var env envelope
	if len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &env) != nil {
		return envelope{}, false
	}
	if env.Type != "result" || env.Subtype == "" || env.IsError == nil {
		return envelope{}, false
	}
	return env, true
}

// answerJSON prefers --json-schema's structured_output and otherwise takes the result text only when it is the answer
// object alone.
func answerJSON(env envelope) ([]byte, error) {
	if so := bytes.TrimSpace(env.StructuredOutput); len(so) > 0 && !bytes.Equal(so, []byte("null")) {
		return so, nil
	}
	return extractObject(env.Result)
}

// extractObject fails closed: the trimmed text must be exactly one JSON object, or exactly one ``` or ```json fence
// whose body is exactly one JSON object, with nothing else around it. An object quoted inside prose is never taken,
// since it may have been copied from untrusted evidence.
func extractObject(text string) ([]byte, error) {
	t := strings.TrimSpace(text)
	if body, ok := fenceBody(t); ok {
		t = strings.TrimSpace(body)
	}
	if !strings.HasPrefix(t, "{") || !json.Valid([]byte(t)) {
		return nil, fmt.Errorf("%w: the answer is not exactly one JSON object", ErrInvalidOutput)
	}
	return []byte(t), nil
}

// fenceBody returns the body of t when t is exactly one ``` or ```json fenced block.
func fenceBody(t string) (string, bool) {
	const fence = "```"
	open, rest, ok := strings.Cut(t, "\n")
	if !ok || !strings.HasPrefix(open, fence) {
		return "", false
	}
	if lang := strings.TrimSpace(open[len(fence):]); lang != "" && lang != "json" {
		return "", false
	}
	body, ok := strings.CutSuffix(rest, fence)
	if !ok || strings.Contains(body, fence) || (body != "" && !strings.HasSuffix(body, "\n")) {
		return "", false
	}
	return body, true
}

// capWriter keeps the first max bytes and records that more arrived instead of failing the child's write.
type capWriter struct {
	buf  bytes.Buffer
	max  int64
	over bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if room := w.max - int64(w.buf.Len()); room < int64(len(p)) {
		w.over = true
		if room > 0 {
			w.buf.Write(p[:room])
		}
		return len(p), nil
	}
	w.buf.Write(p)
	return len(p), nil
}
