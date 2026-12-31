// Package agent runs one investigation of one incident: it reads the incident from the autosre API, asks the model, and writes the
// findings and recommendation back under the run the Job was started for.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/IUCLabs/autosre/internal/apiclient"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/llm"
	"github.com/IUCLabs/autosre/internal/redact"
)

// MaxFindings caps what one run writes, well under the per-incident llm cap.
const MaxFindings = 20

// failTimeout bounds the best-effort call that marks the run failed, which runs even once ctx is cancelled.
const failTimeout = 15 * time.Second

// transcriptTimeout bounds the best-effort transcript upload, short enough that it and the fail mark fit in the pod's termination grace.
const transcriptTimeout = 5 * time.Second

// ErrRunFinished means the run was already failed before this attempt, so there is nothing to do and nothing to mark.
var ErrRunFinished = errors.New("run has already finished")

// ErrInterrupted means an earlier attempt wrote findings but no recommendation; asking the model again would write a second set.
var ErrInterrupted = errors.New("an earlier attempt was interrupted after writing findings")

// API is the part of the autosre API an investigation uses.
type API interface {
	Incident(ctx context.Context, ref string) (incidentapi.DetailResponse, error)
	RecordRun(ctx context.Context, ref string, req incidentapi.RunRequest) (incidentapi.RunResponse, error)
	AddFinding(ctx context.Context, ref string, req incidentapi.FindingRequest) (incidentapi.FindingResponse, bool, error)
	AddRecommendation(ctx context.Context, ref string, req incidentapi.RecommendationRequest) (incidentapi.RecommendationResponse, error)
	AddTranscript(ctx context.Context, ref, runID string, req incidentapi.TranscriptRequest) (incidentapi.TranscriptResponse, bool, error)
}

// Options configures one investigation.
type Options struct {
	API    API
	Runner llm.Runner
	RunID  string
	Ref    string
	Log    *slog.Logger
	// PersonaURL, when set, is fetched at start and appended to the model's system prompt; a failed fetch fails the run.
	PersonaURL string
	// Tools is the runner's --tools value; when set, the prompt names those tools and tells the model to investigate with them.
	Tools string
	// Kube says cluster access was configured; KubeErr, when set, is why it could not be set up, and the prompt says so.
	Kube    bool
	KubeErr string
	// KubeClusterWide says the token works in every namespace; otherwise only in KubeNamespace.
	KubeClusterWide bool
	KubeNamespace   string
	// SiteContext is operator-written context appended to the prompt.
	SiteContext string
	HTTPClient  *http.Client
	// TempDir is where the persona file is written; empty means os.TempDir().
	TempDir string
}

// answer is what the model returns; Schema describes it.
type answer struct {
	Findings       []answerFinding      `json:"findings"`
	Recommendation answerRecommendation `json:"recommendation"`
}

type answerFinding struct {
	Kind     string              `json:"kind"`
	Text     string              `json:"text"`
	Evidence []incident.Evidence `json:"evidence"`
}

type answerRecommendation struct {
	State       string `json:"state"`
	DuplicateOf string `json:"duplicate_of"`
	Rationale   string `json:"rationale"`
	Confidence  string `json:"confidence"`
}

// Schema is the JSON Schema the model's answer must match. It keeps to keywords every structured-output path accepts; lengths and
// counts are enforced when the answer is written.
func Schema() json.RawMessage {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	enum := func(vals []string) map[string]any { return map[string]any{"type": "string", "enum": vals} }
	obj := func(props map[string]any) map[string]any {
		req := make([]string, 0, len(props))
		for k := range props {
			req = append(req, k)
		}
		slices.Sort(req)
		return map[string]any{"type": "object", "properties": props, "required": req, "additionalProperties": false}
	}
	evidence := obj(map[string]any{"type": enum(incident.EvidenceTypes), "ref": str("the query, object, incident ref or URL")})
	finding := obj(map[string]any{
		"kind":     enum(incident.FindingKinds),
		"text":     str(fmt.Sprintf("at most %d characters", incidentapi.MaxFindingText)),
		"evidence": map[string]any{"type": "array", "items": evidence, "description": fmt.Sprintf("at most %d items", incidentapi.MaxEvidence)},
	})
	rec := obj(map[string]any{
		"state":        enum(incident.RecommendableStates),
		"duplicate_of": str(`another incident's ref when state is duplicate, otherwise ""`),
		"rationale":    str(fmt.Sprintf("at most %d characters", incidentapi.MaxRationale)),
		"confidence":   enum(incident.Confidences),
	})
	s := obj(map[string]any{
		"findings":       map[string]any{"type": "array", "items": finding, "description": fmt.Sprintf("at most %d items", MaxFindings)},
		"recommendation": rec,
	})
	b, _ := json.Marshal(s)
	return b
}

// Investigate runs the investigation; after the run has started, any failure is also recorded on the run, best effort.
func Investigate(ctx context.Context, o Options) error {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if !incident.RunIDRE.MatchString(o.RunID) {
		return errors.New("run id must be a Kubernetes object name")
	}
	if !incident.RefRE.MatchString(o.Ref) {
		return errors.New("incident ref must look like inc-<16 hex digits>")
	}
	if o.API == nil || o.Runner == nil {
		return errors.New("agent needs an api client and an llm runner")
	}
	log := o.Log.With("ref", o.Ref, "run_id", o.RunID)
	err := investigate(ctx, o, log)
	if err == nil || errors.Is(err, ErrRunFinished) {
		return err
	}
	log.Error("investigation failed", "err", err)
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failTimeout)
	defer cancel()
	if _, ferr := o.API.RecordRun(fctx, o.Ref, incidentapi.RunRequest{RunID: o.RunID, Status: incident.RunFailed, Error: runError(err)}); ferr != nil {
		log.Warn("could not mark the run failed", "err", ferr)
	}
	return err
}

func investigate(ctx context.Context, o Options, log *slog.Logger) error {
	d, err := o.API.Incident(ctx, o.Ref)
	if err != nil {
		return fmt.Errorf("read incident: %w", err)
	}
	for _, r := range d.Runs {
		if r.RunID != o.RunID {
			continue
		}
		switch r.Status {
		case incident.RunSucceeded:
			log.Info("run already succeeded; nothing to do")
			return nil
		case incident.RunFailed:
			return fmt.Errorf("%w: status %s", ErrRunFinished, r.Status)
		}
	}
	if slices.ContainsFunc(d.Recommendations, func(c incident.Recommendation) bool { return c.RunID == o.RunID }) {
		log.Info("an earlier attempt already stored this run's recommendation; finishing the run")
		if _, err := o.API.RecordRun(ctx, o.Ref, incidentapi.RunRequest{RunID: o.RunID, Status: incident.RunSucceeded}); err != nil {
			return fmt.Errorf("finish run: %w", err)
		}
		return nil
	}
	if slices.ContainsFunc(d.Findings, func(f incident.Finding) bool { return f.RunID == o.RunID }) {
		return ErrInterrupted
	}
	if _, err := o.API.RecordRun(ctx, o.Ref, incidentapi.RunRequest{RunID: o.RunID, Status: incident.RunRunning}); err != nil {
		if isAPIError(err, http.StatusConflict, "run_id") {
			return fmt.Errorf("%w: %v", ErrRunFinished, err)
		}
		return fmt.Errorf("start run: %w", err)
	}
	log.Info("investigation started")

	req := llm.Request{Schema: Schema()}
	if o.PersonaURL != "" {
		path, err := writePersona(ctx, o.HTTPClient, o.PersonaURL, o.TempDir)
		if err != nil {
			return fmt.Errorf("persona: %w", err)
		}
		defer func() { _ = os.Remove(path) }()
		req.PersonaFile = path
	}
	if req.Prompt, err = buildPrompt(d, promptOptions{Tools: o.Tools, Kube: o.Kube, KubeErr: o.KubeErr,
		KubeClusterWide: o.KubeClusterWide, KubeNamespace: o.KubeNamespace, SiteContext: o.SiteContext}); err != nil {
		return fmt.Errorf("build prompt: %w", err)
	}
	raw, sess, err := o.Runner.Run(ctx, req)
	log.Info("model answered", "cost_usd", sess.CostUSD, "turns", sess.Turns, "duration_ms", sess.DurationMS, "subtype", sess.Subtype, "ok", err == nil)
	a, rec, err := readAnswer(o.RunID, o.Ref, raw, err)
	saveTranscript(ctx, o, log, transcript(req.Prompt, raw, sess, err))
	if err != nil {
		return err
	}

	written := 0
	for i, f := range a.Findings {
		if written == MaxFindings {
			log.Warn("model returned more findings than one run may write", "dropped", len(a.Findings)-i)
			break
		}
		req, ok := findingRequest(o.RunID, o.Ref, f)
		if !ok {
			log.Warn("dropped an empty or invalid finding", "index", i)
			continue
		}
		if _, _, err := o.API.AddFinding(ctx, o.Ref, req); err != nil {
			if isAPIError(err, http.StatusConflict, "") {
				log.Warn("incident holds the most llm findings it may; writing no more", "dropped", len(a.Findings)-i)
				break
			}
			if apiclient.IsStatus(err, http.StatusBadRequest) {
				log.Warn("api refused a finding; dropped it", "index", i, "err", err)
				continue
			}
			return fmt.Errorf("write finding %d: %w", i, err)
		}
		written++
	}
	if err := recommend(ctx, o, d.Incident.Ref, rec, log); err != nil {
		return err
	}
	if _, err := o.API.RecordRun(ctx, o.Ref, incidentapi.RunRequest{RunID: o.RunID, Status: incident.RunSucceeded}); err != nil {
		return fmt.Errorf("finish run: %w", err)
	}
	log.Info("investigation succeeded", "findings", written, "recommendation", rec.State, "confidence", rec.Confidence)
	return nil
}

// readAnswer decodes the model's answer and checks its recommendation; err is the model call's own error.
func readAnswer(runID, ref string, raw json.RawMessage, err error) (answer, incidentapi.RecommendationRequest, error) {
	var a answer
	if err != nil {
		return a, incidentapi.RecommendationRequest{}, fmt.Errorf("model: %w", err)
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, incidentapi.RecommendationRequest{}, fmt.Errorf("model answer: %w", err)
	}
	rec, err := recommendationRequest(runID, ref, a.Recommendation)
	return a, rec, err
}

// transcript is what a model call left behind, with the error that ended its use, if any.
func transcript(prompt string, raw json.RawMessage, s llm.Session, err error) incidentapi.TranscriptRequest {
	c := incident.TranscriptContent{
		Prompt: prompt, Output: s.Result, Structured: s.Structured, Subtype: s.Subtype, IsError: s.IsError || err != nil, StopReason: s.StopReason,
		Model: s.Model, CostUSD: s.CostUSD, Turns: s.Turns, DurationMS: s.DurationMS, DurationAPIMS: s.DurationAPIMS, InputTokens: s.InputTokens,
		OutputTokens: s.OutputTokens, CacheReadTokens: s.CacheReadInputTokens, CacheCreationTokens: s.CacheCreationInputTokens, SessionID: s.SessionID,
	}
	if c.Structured == "" && len(raw) > 0 {
		c.Structured = string(raw)
	}
	if c.Model == "" {
		c.Model = strings.Join(s.Models, ",")
	}
	errs := slices.Clone(s.Errors)
	if err != nil {
		errs = append([]string{err.Error()}, errs...)
	}
	c.Error = strings.Join(errs, "\n")
	return incidentapi.TranscriptRequest{TranscriptContent: c}
}

// saveTranscript stores the session under the run's first free seq, best effort: a failure is logged and never changes the run.
// It runs even once ctx is cancelled, so a timed-out session is still kept.
func saveTranscript(ctx context.Context, o Options, log *slog.Logger, req incidentapi.TranscriptRequest) {
	tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), transcriptTimeout)
	defer cancel()
	for seq := 1; seq <= incident.MaxTranscripts; seq++ {
		req.Seq = seq
		resp, _, err := o.API.AddTranscript(tctx, o.Ref, o.RunID, req)
		if isAPIError(err, http.StatusConflict, "seq") {
			continue
		}
		if err != nil {
			log.Warn("could not save the session transcript", "seq", seq, "err", err)
			return
		}
		log.Info("session transcript saved", "seq", resp.Transcript.Seq, "bytes", resp.Transcript.Bytes, "truncated", resp.Transcript.Truncated,
			"redactions", resp.Transcript.Redactions)
		return
	}
	log.Warn("could not save the session transcript: the run holds the most it may")
}

// recommendationRequest checks the model's recommendation before anything is written; a duplicate_of the API would refuse turns the
// recommendation into needs_info, keeping the rationale.
func recommendationRequest(runID, ref string, r answerRecommendation) (incidentapi.RecommendationRequest, error) {
	req := incidentapi.RecommendationRequest{RunID: runID, State: strings.TrimSpace(r.State), Confidence: strings.TrimSpace(r.Confidence),
		Rationale: clean(r.Rationale, incidentapi.MaxRationale, true)}
	switch {
	case req.Rationale == "":
		return req, errors.New("model gave a recommendation without a rationale")
	case !slices.Contains(incident.RecommendableStates, req.State):
		return req, fmt.Errorf("model recommended unknown state %q", clean(req.State, 40, false))
	case !slices.Contains(incident.Confidences, req.Confidence):
		return req, fmt.Errorf("model gave unknown confidence %q", clean(req.Confidence, 40, false))
	}
	if req.State != incident.TriageDuplicate {
		return req, nil
	}
	req.DuplicateOf = strings.TrimSpace(r.DuplicateOf)
	switch {
	case req.DuplicateOf == "":
		return downgrade(req, "it named no duplicate_of"), nil
	case req.DuplicateOf == ref:
		return downgrade(req, "it named this incident as duplicate_of"), nil
	case !incident.RefRE.MatchString(req.DuplicateOf):
		return downgrade(req, "its duplicate_of was not an incident ref"), nil
	}
	return req, nil
}

// downgrade turns a duplicate recommendation with an unusable target into needs_info, saying why in the rationale.
func downgrade(req incidentapi.RecommendationRequest, why string) incidentapi.RecommendationRequest {
	req.State, req.DuplicateOf = incident.TriageNeedsInfo, ""
	req.Rationale = clean("[autosre: the model recommended duplicate, but "+why+"; recorded as needs_info] "+req.Rationale, incidentapi.MaxRationale, true)
	return req
}

// recommend writes the run's one recommendation. A duplicate whose target the API cannot find is retried once as needs_info; a
// conflict is accepted when a retried earlier attempt already stored it.
func recommend(ctx context.Context, o Options, ref string, req incidentapi.RecommendationRequest, log *slog.Logger) error {
	_, err := o.API.AddRecommendation(ctx, o.Ref, req)
	if err != nil && req.State == incident.TriageDuplicate && isAPIError(err, http.StatusBadRequest, "duplicate_of") {
		log.Warn("api refused the duplicate_of target; recommending needs_info", "err", err)
		req = downgrade(req, "the api refused its duplicate_of")
		_, err = o.API.AddRecommendation(ctx, o.Ref, req)
	}
	if err == nil {
		return nil
	}
	if !apiclient.IsStatus(err, http.StatusConflict) {
		return fmt.Errorf("write recommendation: %w", err)
	}
	d, gerr := o.API.Incident(ctx, ref)
	if gerr == nil && slices.ContainsFunc(d.Recommendations, func(c incident.Recommendation) bool { return c.RunID == o.RunID }) {
		return nil
	}
	return fmt.Errorf("write recommendation: %w", err)
}

// isAPIError reports whether err is an APIError with the given status that blamed field ("" for none).
func isAPIError(err error, status int, field string) bool {
	var ae *apiclient.APIError
	return errors.As(err, &ae) && ae.Status == status && ae.Field == field
}

// findingRequest cleans a model finding to what the API accepts, dropping evidence it would refuse or that holds a credential; ok is
// false when nothing is left.
func findingRequest(runID, ref string, f answerFinding) (incidentapi.FindingRequest, bool) {
	req := incidentapi.FindingRequest{RunID: runID, Kind: strings.TrimSpace(f.Kind), Text: clean(f.Text, incidentapi.MaxFindingText, true)}
	if req.Text == "" || !slices.Contains(incident.FindingKinds, req.Kind) {
		return req, false
	}
	for _, e := range f.Evidence {
		if len(req.Evidence) == incidentapi.MaxEvidence {
			break
		}
		e.Type, e.Ref = strings.TrimSpace(e.Type), strings.TrimSpace(e.Ref)
		if !slices.Contains(incident.EvidenceTypes, e.Type) || e.Ref == "" || utf8.RuneCountInString(e.Ref) > incidentapi.MaxEvidenceRef ||
			clean(e.Ref, incidentapi.MaxEvidenceRef, false) != e.Ref {
			continue
		}
		switch e.Type {
		case "incident":
			if !incident.RefRE.MatchString(e.Ref) || e.Ref == ref {
				continue
			}
		case "link":
			if u, err := url.Parse(e.Ref); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
				continue
			}
		}
		req.Evidence = append(req.Evidence, e)
	}
	return req, true
}

// clean drops the control and invisible characters the API refuses, keeping newlines and tabs only when multiline, redacts
// credentials, and only then clips to max characters, so a credential is never cut into a fragment the redaction would miss.
func clean(s string, max int, multiline bool) string {
	s = strings.Map(func(r rune) rune {
		if (r == '\n' || r == '\t') && multiline {
			return r
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	s, _ = redact.Secrets(s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return strings.TrimSpace(s)
}

// runError is the error text stored on a failed run.
func runError(err error) string {
	if s := clean(err.Error(), incidentapi.MaxRunError, true); s != "" {
		return s
	}
	return "investigation failed"
}
