// Package api serves incidents and their triage over HTTP: a list with
// filters and search, a detail read, a triage endpoint whose transitions
// are checked against the caller's actor class and audited, and investigation
// writes: run status, findings and a per-run triage recommendation; and the
// agent queue, which a human approver reorders.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Paths the handler serves.
const (
	ListPath   = "/api/v1/incidents"
	DetailPath = "/api/v1/incidents/{ref}"
	TriagePath = "/api/v1/incidents/{ref}/triage"
)

// Rule annotations a detail read turns into a suggested issue target and public summary.
const (
	IssueRepoAnnotation     = "sre_issue_repo"
	PublicSummaryAnnotation = "sre_public_summary"
)

// Limits on requests.
const (
	MaxReason    = 2000
	DefaultLimit = 100
	MaxLimit     = 500
	// MaxQuery bounds the q search text, in characters.
	MaxQuery = 200
	// MaxLabelFilters bounds the label search terms.
	MaxLabelFilters = 10
	MaxLabelValue   = 1024
	// DetailIssues bounds the issues a detail read lists; page the rest through the issue list's incident filter.
	DetailIssues = 100
	maxBody      = 16 << 10
)

var labelNameRE = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// Triage request outcomes, also the values of the requests metric's outcome label.
const (
	OutcomeChanged      = "changed"
	OutcomeUnchanged    = "unchanged"
	OutcomeInvalid      = "invalid"
	OutcomeForbidden    = "forbidden"
	OutcomeConflict     = "conflict"
	OutcomeNotFound     = "not_found"
	OutcomeUnauthorized = "unauthorized"
	OutcomeError        = "error"
	// OutcomeRead counts a served transcript read.
	OutcomeRead = "read"
)

var outcomes = []string{OutcomeChanged, OutcomeUnchanged, OutcomeInvalid, OutcomeForbidden, OutcomeConflict, OutcomeNotFound, OutcomeUnauthorized, OutcomeError}

// Metrics are the incident API's collectors.
type Metrics struct {
	requests        *prometheus.CounterVec
	transitions     *prometheus.CounterVec
	investigation   *prometheus.CounterVec
	transcriptReads *prometheus.CounterVec
	queue           *prometheus.CounterVec
}

// NewMetrics registers the incident API collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_triage_requests_total",
			Help: "Triage API requests, by outcome (changed, unchanged, invalid, forbidden, conflict, not_found, unauthorized, error).",
		}, []string{"outcome"}),
		transitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_incident_transitions_total",
			Help: "Triage transitions made through the API, by target state and actor class.",
		}, []string{"to", "actor_class"}),
		investigation: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_investigation_requests_total",
			Help: "Investigation write requests, by endpoint (run, finding, recommendation, transcript) and outcome.",
		}, []string{"endpoint", "outcome"}),
		transcriptReads: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_transcript_reads_total",
			Help: "Transcript read requests, by outcome (read, forbidden, not_found, unauthorized, error).",
		}, []string{"outcome"}),
		queue: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_agent_queue_requests_total",
			Help: "Agent queue API requests, by endpoint (read, move, unpin) and outcome.",
		}, []string{"endpoint", "outcome"}),
	}
	reg.MustRegister(m.requests, m.transitions, m.investigation, m.transcriptReads, m.queue)
	for _, o := range outcomes {
		m.requests.WithLabelValues(o)
	}
	for _, e := range []string{endpointRun, endpointFinding, endpointRecommendation, endpointTranscript} {
		for _, o := range append([]string{OutcomeCreated}, outcomes...) {
			m.investigation.WithLabelValues(e, o)
		}
	}
	for _, o := range []string{OutcomeRead, OutcomeForbidden, OutcomeNotFound, OutcomeUnauthorized, OutcomeError} {
		m.transcriptReads.WithLabelValues(o)
	}
	for _, o := range []string{OutcomeOK, OutcomeNotFound, OutcomeForbidden, OutcomeUnauthorized, OutcomeError} {
		m.queue.WithLabelValues(endpointQueueRead, o)
	}
	for _, e := range []string{endpointQueueMove, endpointQueueUnpin} {
		for _, o := range outcomes {
			m.queue.WithLabelValues(e, o)
		}
	}
	return m
}

// Store is the incident persistence the handler needs.
type Store interface {
	List(ctx context.Context, f incident.Filter) ([]incident.View, error)
	Get(ctx context.Context, ref string, also func(context.Context, pgx.Tx) error) (incident.Detail, error)
	Triage(ctx context.Context, t incident.Transition) (incident.View, bool, error)
	RecordRun(ctx context.Context, u incident.RunUpdate) (incident.Run, bool, error)
	AddFinding(ctx context.Context, f incident.NewFinding) (incident.Finding, bool, error)
	AddRecommendation(ctx context.Context, r incident.NewRecommendation) (incident.Recommendation, error)
	AddTranscript(ctx context.Context, t incident.NewTranscript) (incident.Transcript, bool, error)
	Transcripts(ctx context.Context, ref, runID string) ([]incident.Transcript, error)
}

// Issues lists the issues a detail read shows, inside the incident's read transaction.
type Issues interface {
	ListIn(ctx context.Context, tx pgx.Tx, f issue.ListFilter) ([]issue.Summary, error)
}

// Options configures a Handler.
type Options struct {
	Tokens *auth.Tokens
	Store  Store
	Issues Issues
	// Targets, when set, says whether a suggested target is in the issue allowlist; nil when no provider is configured.
	Targets *issue.Targets
	// Reads bounds the list and detail reads; share one gate with every other API read.
	Reads *dbread.Gate
	// Queue serves the agent queue; nil when investigation Jobs are off, and the queue endpoints answer 404.
	Queue QueueStore
	// AgentMaxIncidentAge and AgentMaxConcurrent are the Job controller's agent_max_incident_age and agent_max_concurrent.
	AgentMaxIncidentAge time.Duration
	AgentMaxConcurrent  int
	Metrics             *Metrics
	Log                 *slog.Logger
	Now                 func() time.Time
}

// Handler serves the incident API.
type Handler struct{ o Options }

// NewHandler builds the API; it needs at least one token, as no tokens means the API stays unmounted.
func NewHandler(o Options) (*Handler, error) {
	if o.Tokens.Len() == 0 {
		return nil, errors.New("incident api has no tokens")
	}
	if o.Store == nil || o.Issues == nil || o.Metrics == nil {
		return nil, errors.New("incident api needs a store, issues and metrics")
	}
	if o.Queue != nil && (o.AgentMaxIncidentAge <= 0 || o.AgentMaxConcurrent < 1) {
		return nil, errors.New("incident api agent queue needs a max incident age and max concurrency")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Reads == nil {
		o.Reads = dbread.NewGate(0, 0)
	}
	return &Handler{o: o}, nil
}

// Register mounts the endpoints on anything with a ServeMux-style Handle.
func (h *Handler) Register(handle func(pattern string, handler http.Handler)) {
	handle("GET "+ListPath, http.HandlerFunc(h.list))
	handle("GET "+DetailPath, http.HandlerFunc(h.detail))
	handle("POST "+TriagePath, http.HandlerFunc(h.triage))
	handle("POST "+RunsPath, http.HandlerFunc(h.run))
	handle("POST "+FindingsPath, http.HandlerFunc(h.finding))
	handle("POST "+RecommendationsPath, http.HandlerFunc(h.recommendation))
	handle("POST "+TranscriptPath, http.HandlerFunc(h.transcript))
	handle("GET "+TranscriptPath, http.HandlerFunc(h.transcripts))
	handle("GET "+QueuePath, http.HandlerFunc(h.queue))
	handle("POST "+QueueMovesPath, http.HandlerFunc(h.queueMove))
}

type errorBody struct {
	Error string `json:"error"`
	Field string `json:"field,omitempty"`
}

// ListResponse is the body of GET /api/v1/incidents; Next is the before value for the following page.
type ListResponse struct {
	Incidents []incident.View `json:"incidents"`
	Next      string          `json:"next,omitempty"`
}

// DetailResponse is the body of GET /api/v1/incidents/{ref}: the incident, its timeline oldest first, its issues newest
// first, its investigation runs, findings and recommendations oldest first, all from one snapshot, and what its rule
// suggests for an issue.
type DetailResponse struct {
	Incident        incident.View             `json:"incident"`
	LinksTruncated  bool                      `json:"links_truncated"`
	Events          []incident.TimelineEvent  `json:"events"`
	EventsTruncated bool                      `json:"events_truncated"`
	Issues          []issue.Summary           `json:"issues"`
	IssuesTruncated bool                      `json:"issues_truncated"`
	Suggested       Suggestion                `json:"suggested"`
	Runs            []incident.Run            `json:"runs"`
	Findings        []incident.Finding        `json:"findings"`
	Recommendations []incident.Recommendation `json:"recommendations"`
}

// Suggestion pre-fills an issue from the firing rule's annotations; the issue API still checks everything when it is submitted.
type Suggestion struct {
	// Target is sre_issue_repo in canonical provider:path form, in the allowlist's spelling when listed; empty when it does not parse.
	Target string `json:"target,omitempty"`
	// TargetAllowed is whether the issue API would accept Target.
	TargetAllowed bool `json:"target_allowed"`
	// Summary is sre_public_summary as the rule wrote it.
	Summary string `json:"summary,omitempty"`
}

// TriageRequest is the body of POST /api/v1/incidents/{ref}/triage.
type TriageRequest struct {
	State         string `json:"state"`
	Reason        string `json:"reason,omitempty"`
	ExpectedState string `json:"expected_state,omitempty"`
	// DuplicateOf names the incident a move to duplicate duplicates; required for that state and refused for any other.
	DuplicateOf string `json:"duplicate_of,omitempty"`
}

// TriageResponse says whether the call moved the incident, and how many held issues the move released or cancelled.
type TriageResponse struct {
	Incident        incident.View `json:"incident"`
	Changed         bool          `json:"changed"`
	IssuesReleased  int64         `json:"issues_released,omitempty"`
	IssuesCancelled int64         `json:"issues_cancelled,omitempty"`
}

// actor authenticates a read; a delegate reads only as the verified person in its user token.
func (h *Handler) actor(w http.ResponseWriter, r *http.Request) (auth.Actor, bool) {
	return h.authenticate(w, r, h.o.Tokens.ForRead, "read", nil)
}

// writer authenticates a triage call; a delegate needs a verified user token and acts as that person.
func (h *Handler) writer(w http.ResponseWriter, r *http.Request) (auth.Actor, bool) {
	return h.authenticate(w, r, h.o.Tokens.ForWrite, "triage", func(o string) { h.o.Metrics.requests.WithLabelValues(o).Inc() })
}

// authenticate maps auth errors to 401, 403 and 503; writes pass count to record the refusal in their metric, reads pass nil.
func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request, check func(*http.Request) (auth.Actor, error), op string, count func(string)) (auth.Actor, bool) {
	a, err := check(r)
	refuse := func(code int, outcome, msg string) {
		if count != nil {
			count(outcome)
		}
		writeJSON(w, code, errorBody{Error: msg})
	}
	switch {
	case err == nil:
		return a, true
	case errors.Is(err, auth.ErrForbidden):
		h.o.Log.Info(op+" refused: user token", "err", err)
		refuse(http.StatusForbidden, OutcomeForbidden, "a verified user token in "+auth.UserTokenHeader+" from a permitted user is required")
	case errors.Is(err, auth.ErrUnavailable):
		h.o.Log.Warn(op+" refused: identity provider unavailable", "err", err)
		refuse(http.StatusServiceUnavailable, OutcomeError, auth.ErrUnavailable.Error())
	default:
		h.o.Log.Debug(op+" unauthorized", "err", err)
		w.Header().Set("WWW-Authenticate", `Bearer realm="autosre"`)
		refuse(http.StatusUnauthorized, OutcomeUnauthorized, "unauthorized")
	}
	return auth.Actor{}, false
}

var listParams = []string{"state", "open", "alert_status", "stale_wont_fix", "q", "label", "before", "limit"}

// repeatable are the list parameters that may be given more than once.
var repeatable = []string{"state", "label"}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.actor(w, r); !ok {
		return
	}
	f, field, msg := parseFilter(r.URL.Query())
	if field != "" {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: msg, Field: field})
		return
	}
	f.Now = h.o.Now()
	ctx, done, err := h.o.Reads.Enter(r.Context())
	var views []incident.View
	if err == nil {
		views, err = h.o.Store.List(ctx, f)
	}
	done()
	if errors.Is(err, incident.ErrUnknownCursor) {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "names no incident", Field: "before"})
		return
	}
	if err != nil {
		h.readFailed(w, "incident list", err)
		return
	}
	resp := ListResponse{Incidents: views}
	if len(views) == f.Limit {
		resp.Next = views[len(views)-1].Ref
	}
	writeJSON(w, http.StatusOK, resp)
}

func parseBool(v string) (bool, bool) {
	b, err := strconv.ParseBool(v)
	return b, err == nil
}

// parseFilter rejects unknown and repeated parameters so a typo cannot silently widen the list.
func parseFilter(q url.Values) (incident.Filter, string, string) {
	f := incident.Filter{Limit: DefaultLimit}
	for k, vs := range q {
		if !slices.Contains(listParams, k) {
			return f, k, "is not a known parameter"
		}
		if !slices.Contains(repeatable, k) && len(vs) > 1 {
			return f, k, "may be given once"
		}
	}
	for _, v := range q["state"] {
		for s := range strings.SplitSeq(v, ",") {
			if s = strings.TrimSpace(s); !incident.ValidState(s) {
				return f, "state", "must be one of " + strings.Join(incident.TriageStates, ", ")
			}
			f.States = append(f.States, s)
		}
	}
	if v := q.Get("open"); v != "" {
		b, ok := parseBool(v)
		if !ok {
			return f, "open", "must be true or false"
		}
		f.Open = &b
	}
	switch v := q.Get("alert_status"); v {
	case "", "firing", "resolved":
		f.AlertStatus = v
	default:
		return f, "alert_status", "must be firing or resolved"
	}
	if v := q.Get("stale_wont_fix"); v != "" {
		b, ok := parseBool(v)
		if !ok {
			return f, "stale_wont_fix", "must be true or false"
		}
		f.StaleWontFix = b
	}
	if v, ok := q["q"]; ok {
		s := strings.TrimSpace(v[0])
		if s == "" || utf8.RuneCountInString(s) > MaxQuery || strings.ContainsAny(s, "\n\t") || !cleanText(s) {
			return f, "q", "must be 1 to " + strconv.Itoa(MaxQuery) + " characters on one line"
		}
		f.Query = s
	}
	if field, msg := parseLabels(q["label"], &f); field != "" {
		return f, field, msg
	}
	if v := q.Get("before"); v != "" {
		if !incident.RefRE.MatchString(v) {
			return f, "before", "must be an incident ref"
		}
		f.Before = v
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > MaxLimit {
			return f, "limit", "must be 1 to " + strconv.Itoa(MaxLimit)
		}
		f.Limit = n
	}
	return f, "", ""
}

// parseLabels reads label=name=value search terms; every term must match exactly.
func parseLabels(vs []string, f *incident.Filter) (string, string) {
	if len(vs) == 0 {
		return "", ""
	}
	if len(vs) > MaxLabelFilters {
		return "label", "may be given at most " + strconv.Itoa(MaxLabelFilters) + " times"
	}
	f.Labels = map[string]string{}
	for _, v := range vs {
		name, value, ok := strings.Cut(v, "=")
		switch {
		case !ok || !labelNameRE.MatchString(name):
			return "label", "must be name=value with a label name"
		case utf8.RuneCountInString(value) > MaxLabelValue || !cleanText(value):
			return "label", "value must be at most " + strconv.Itoa(MaxLabelValue) + " characters with no control characters"
		}
		if _, dup := f.Labels[name]; dup {
			return "label", "names " + name + " more than once"
		}
		f.Labels[name] = value
	}
	return "", ""
}

func (h *Handler) detail(w http.ResponseWriter, r *http.Request) {
	if _, ok := h.actor(w, r); !ok {
		return
	}
	ref := r.PathValue("ref")
	if !incident.RefRE.MatchString(ref) {
		writeJSON(w, http.StatusNotFound, errorBody{Error: "not found"})
		return
	}
	ctx, done, err := h.o.Reads.Enter(r.Context())
	var d incident.Detail
	var issues []issue.Summary
	if err == nil {
		d, err = h.o.Store.Get(ctx, ref, func(ctx context.Context, tx pgx.Tx) error {
			var err error
			issues, err = h.o.Issues.ListIn(ctx, tx, issue.ListFilter{IncidentRef: ref, Limit: DetailIssues + 1})
			return err
		})
	}
	done()
	if errors.Is(err, incident.ErrNotFound) {
		writeJSON(w, http.StatusNotFound, errorBody{Error: "not found"})
		return
	}
	if err != nil {
		h.readFailed(w, "incident read", err)
		return
	}
	resp := DetailResponse{Incident: d.View, Events: d.Events, EventsTruncated: d.EventsTruncated, LinksTruncated: d.LinksTruncated,
		Issues: issues, Suggested: h.suggest(d.Annotations), Runs: d.Runs, Findings: d.Findings, Recommendations: d.Recommendations}
	if len(issues) > DetailIssues {
		resp.Issues, resp.IssuesTruncated = issues[:DetailIssues], true
	}
	if resp.Runs == nil {
		resp.Runs = []incident.Run{}
	}
	if resp.Findings == nil {
		resp.Findings = []incident.Finding{}
	}
	if resp.Recommendations == nil {
		resp.Recommendations = []incident.Recommendation{}
	}
	writeJSON(w, http.StatusOK, resp)
}

// readFailed answers a failed read with 503; one that ran out of time or read slots also says when to retry.
func (h *Handler) readFailed(w http.ResponseWriter, what string, err error) {
	if dbread.TimedOut(err) {
		h.o.Log.Warn(what + " timed out")
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "read timed out or too many reads; retry"})
		return
	}
	h.o.Log.Warn(what + " failed")
	h.o.Log.Debug(what+" error", "err", err)
	writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "store failed"})
}

// suggest reads the rule's issue annotations; a target outside the allowlist is still shown, marked not allowed.
func (h *Handler) suggest(annotations map[string]string) Suggestion {
	s := Suggestion{Summary: strings.TrimSpace(annotations[PublicSummaryAnnotation])}
	raw := strings.TrimSpace(annotations[IssueRepoAnnotation])
	if raw == "" {
		return s
	}
	t, err := provider.ParseTarget(raw)
	if err != nil {
		return s
	}
	s.Target = t.String()
	if h.o.Targets != nil {
		if c, _, err := h.o.Targets.Resolve(t); err == nil {
			s.Target, s.TargetAllowed = c.String(), true
		}
	}
	return s
}

func (h *Handler) reject(w http.ResponseWriter, code int, outcome, msg, field string) {
	h.o.Metrics.requests.WithLabelValues(outcome).Inc()
	writeJSON(w, code, errorBody{Error: msg, Field: field})
}

func (h *Handler) triage(w http.ResponseWriter, r *http.Request) {
	a, ok := h.writer(w, r)
	if !ok {
		return
	}
	ref := r.PathValue("ref")
	if !incident.RefRE.MatchString(ref) {
		h.reject(w, http.StatusNotFound, OutcomeNotFound, "not found", "")
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		h.reject(w, http.StatusUnsupportedMediaType, OutcomeInvalid, "content type must be application/json", "")
		return
	}
	req, field, msg := decodeTriage(http.MaxBytesReader(w, r.Body, maxBody))
	if field == "" && req.DuplicateOf == ref {
		field, msg = "duplicate_of", "must name another incident"
	}
	if field != "" {
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, msg, field)
		return
	}
	v, changed, err := h.o.Store.Triage(r.Context(), incident.Transition{
		Ref: ref, To: req.State, Reason: req.Reason, Expect: req.ExpectedState, DuplicateOf: req.DuplicateOf, Actor: a,
	})
	switch {
	case errors.Is(err, incident.ErrNotFound):
		h.reject(w, http.StatusNotFound, OutcomeNotFound, "not found", "")
	case errors.Is(err, incident.ErrForbidden):
		h.o.Log.Info("triage refused", "ref", ref, "to", req.State, "actor", a.Name, "actor_class", a.Class, "via", a.Via)
		h.reject(w, http.StatusForbidden, OutcomeForbidden, "actor class "+string(a.Class)+" may not set "+req.State, "state")
	case errors.Is(err, incident.ErrReasonRequired):
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, req.State+" requires a reason", "reason")
	case errors.Is(err, incident.ErrInvalidTransition):
		h.reject(w, http.StatusConflict, OutcomeConflict, "cannot move to "+req.State+" from the current state", "state")
	case errors.Is(err, incident.ErrStale):
		h.reject(w, http.StatusConflict, OutcomeConflict, "incident is not in expected_state", "expected_state")
	case errors.Is(err, incident.ErrTargetRequired), errors.Is(err, incident.ErrTargetUnexpected), errors.Is(err, incident.ErrTargetSelf),
		errors.Is(err, incident.ErrTargetNotFound):
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, err.Error(), "duplicate_of")
	case errors.Is(err, incident.ErrTargetCycle), errors.Is(err, incident.ErrTargetChanged):
		h.reject(w, http.StatusConflict, OutcomeConflict, err.Error(), "duplicate_of")
	case errors.Is(err, incident.ErrConflict):
		h.reject(w, http.StatusConflict, OutcomeConflict, "only the newest incident for this alert can be reopened, and only while no other is open", "")
	case err != nil:
		h.o.Log.Warn("triage not stored")
		h.o.Log.Debug("triage store error", "err", err)
		h.reject(w, http.StatusServiceUnavailable, OutcomeError, "store failed", "")
	case !changed:
		h.o.Metrics.requests.WithLabelValues(OutcomeUnchanged).Inc()
		writeJSON(w, http.StatusOK, TriageResponse{Incident: v})
	default:
		h.o.Metrics.requests.WithLabelValues(OutcomeChanged).Inc()
		h.o.Metrics.transitions.WithLabelValues(req.State, string(a.Class)).Inc()
		h.o.Log.Info("incident triaged", "ref", ref, "to", req.State, "duplicate_of", req.DuplicateOf, "actor", a.Name, "actor_class", a.Class, "via", a.Via,
			"issues_released", v.IssuesReleased, "issues_cancelled", v.IssuesCancelled)
		writeJSON(w, http.StatusOK, TriageResponse{Incident: v, Changed: true, IssuesReleased: v.IssuesReleased, IssuesCancelled: v.IssuesCancelled})
	}
}

// decodeTriage reads one JSON object with no unknown fields and checks its shape; transition rules are the store's.
func decodeTriage(body io.Reader) (TriageRequest, string, string) {
	var req TriageRequest
	b, err := io.ReadAll(body)
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return req, "body", "is too large"
		}
		return req, "body", "could not be read"
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, "body", "must be one JSON object with state, reason, expected_state and duplicate_of"
	}
	if trailingData(dec) {
		return req, "body", "has data after the JSON object"
	}
	req.State, req.Reason, req.ExpectedState = strings.TrimSpace(req.State), strings.TrimSpace(req.Reason), strings.TrimSpace(req.ExpectedState)
	req.DuplicateOf = strings.TrimSpace(req.DuplicateOf)
	switch {
	case req.State == "":
		return req, "state", "is required"
	case !incident.ValidState(req.State):
		return req, "state", "must be one of " + strings.Join(incident.TriageStates, ", ")
	case req.ExpectedState != "" && !incident.ValidState(req.ExpectedState):
		return req, "expected_state", "must be one of " + strings.Join(incident.TriageStates, ", ")
	case req.State == incident.TriageDuplicate && req.DuplicateOf == "":
		return req, "duplicate_of", "is required for duplicate"
	case req.State != incident.TriageDuplicate && req.DuplicateOf != "":
		return req, "duplicate_of", "is only allowed with state duplicate"
	case req.DuplicateOf != "" && !incident.RefRE.MatchString(req.DuplicateOf):
		return req, "duplicate_of", "must be an incident ref"
	case utf8.RuneCountInString(req.Reason) > MaxReason:
		return req, "reason", "must be at most " + strconv.Itoa(MaxReason) + " characters"
	case !cleanText(req.Reason):
		return req, "reason", "must not contain control or invisible characters"
	}
	return req, "", ""
}

func cleanText(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
