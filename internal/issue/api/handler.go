package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	"unicode/utf8"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/dbread"
	"github.com/IUCLabs/autosre/internal/issue"
)

// Paths the handler serves.
const (
	CreatePath = "/api/v1/issues"
	StatusPath = "/api/v1/issues/{ref}"
)

const readTimeout = 30 * time.Second

// List limits.
const (
	DefaultLimit = 100
	MaxLimit     = 500
)

// Request outcomes, also the values of the requests metric's outcome label.
const (
	OutcomeAccepted          = "accepted"
	OutcomeDuplicate         = "duplicate"
	OutcomeConflict          = "conflict"
	OutcomeInvalid           = "invalid"
	OutcomeRejectedSanitiser = "rejected_sanitiser"
	OutcomeUnauthorized      = "unauthorized"
	OutcomeForbidden         = "forbidden"
	OutcomeError             = "error"
)

// Metrics are the issue API's collectors.
type Metrics struct {
	requests *prometheus.CounterVec
}

// NewMetrics registers the API collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{requests: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "autosre_issue_api_requests_total",
		Help: "Issue API requests, by outcome (accepted, duplicate, conflict, invalid, rejected_sanitiser, unauthorized, forbidden, error).",
	}, []string{"outcome"})}
	reg.MustRegister(m.requests)
	for _, o := range []string{OutcomeAccepted, OutcomeDuplicate, OutcomeConflict, OutcomeInvalid, OutcomeRejectedSanitiser, OutcomeUnauthorized, OutcomeForbidden, OutcomeError} {
		m.requests.WithLabelValues(o)
	}
	return m
}

// Options configures a Handler.
type Options struct {
	Tokens  *auth.Tokens
	Targets *issue.Targets
	// Labels are the labels callers may ask for, in their configured spelling.
	Labels []string
	Store  Store
	// Reads bounds the list read; share one gate with every other API read.
	Reads   *dbread.Gate
	Metrics *Metrics
	Log     *slog.Logger
	NewRef  func() (string, error)
}

// Handler serves the issue API.
type Handler struct {
	o      Options
	labels map[string]string
}

// NewHandler builds the API; it needs at least one token, as no tokens disables the API instead.
func NewHandler(o Options) (*Handler, error) {
	if o.Tokens.Len() == 0 {
		return nil, errors.New("issue api has no tokens")
	}
	if o.Targets == nil || o.Store == nil || o.Metrics == nil {
		return nil, errors.New("issue api needs targets, a store and metrics")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.NewRef == nil {
		o.NewRef = NewRef
	}
	if o.Reads == nil {
		o.Reads = dbread.NewGate(0, 0)
	}
	h := &Handler{o: o, labels: map[string]string{}}
	for _, l := range o.Labels {
		h.labels[strings.ToLower(l)] = l
	}
	return h, nil
}

// NewRef returns an opaque issue reference.
func NewRef() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "iss-" + hex.EncodeToString(b[:]), nil
}

// Register mounts the endpoints on anything with a ServeMux-style Handle.
func (h *Handler) Register(handle func(pattern string, handler http.Handler)) {
	handle("POST "+CreatePath, http.HandlerFunc(h.create))
	handle("GET "+StatusPath, http.HandlerFunc(h.status))
	handle("GET "+CreatePath, http.HandlerFunc(h.list))
}

type errorBody struct {
	Error  string       `json:"error"`
	Fields []FieldError `json:"fields,omitempty"`
}

// authorized authenticates a status read; a delegate reads only as the verified person in its user token.
func (h *Handler) authorized(w http.ResponseWriter, r *http.Request) bool {
	_, err := h.o.Tokens.ForRead(r)
	return h.authenticated(w, err, "issue read")
}

// writer authenticates a submission; a delegate needs a verified user token.
func (h *Handler) writer(w http.ResponseWriter, r *http.Request) bool {
	a, err := h.o.Tokens.ForWrite(r)
	if err == nil && a.Via != "" {
		h.o.Log.Info("issue submitted via delegate", "actor", a.Name, "via", a.Via)
	}
	return h.authenticated(w, err, "issue request")
}

// authenticated maps an auth error to 401, 403 or 503.
func (h *Handler) authenticated(w http.ResponseWriter, err error, op string) bool {
	switch {
	case err == nil:
		return true
	case errors.Is(err, auth.ErrForbidden):
		h.o.Log.Info(op+" refused: user token", "err", err)
		h.reject(w, http.StatusForbidden, OutcomeForbidden, "a verified user token in "+auth.UserTokenHeader+" from a permitted user is required", nil)
	case errors.Is(err, auth.ErrUnavailable):
		h.o.Log.Warn(op+" refused: identity provider unavailable", "err", err)
		h.reject(w, http.StatusServiceUnavailable, OutcomeError, "identity provider unavailable", nil)
	default:
		h.o.Metrics.requests.WithLabelValues(OutcomeUnauthorized).Inc()
		w.Header().Set("WWW-Authenticate", `Bearer realm="autosre"`)
		writeJSON(w, http.StatusUnauthorized, errorBody{Error: "unauthorized"})
	}
	return false
}

func (h *Handler) reject(w http.ResponseWriter, code int, outcome, msg string, fields []FieldError) {
	h.o.Metrics.requests.WithLabelValues(outcome).Inc()
	if outcome == OutcomeInvalid || outcome == OutcomeRejectedSanitiser {
		names := make([]string, 0, len(fields))
		for _, f := range fields {
			names = append(names, f.Field)
		}
		h.o.Log.Info("issue request rejected", "outcome", outcome, "fields", strings.Join(names, ","))
	}
	writeJSON(w, code, errorBody{Error: msg, Fields: fields})
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	if !h.writer(w, r) {
		return
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(readTimeout))
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		h.reject(w, http.StatusUnsupportedMediaType, OutcomeInvalid, "content type must be application/json", nil)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			h.reject(w, http.StatusRequestEntityTooLarge, OutcomeInvalid, fmt.Sprintf("body exceeds %d bytes", maxRequestBody), nil)
			return
		}
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, "body could not be read", nil)
		return
	}
	req, fields := decode(b)
	if fields != nil {
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, "invalid request", fields)
		return
	}
	req.normalise()
	fields = req.validate()
	private, maxBody := false, 0
	if req.Target.set {
		f, p, mb := h.checkTarget(&req)
		fields, private, maxBody = append(fields, f...), p, mb
	}
	if len(fields) > 0 {
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, "invalid request", fields)
		return
	}
	if !private {
		if f := req.scrubbed(); len(f) > 0 {
			h.reject(w, http.StatusUnprocessableEntity, OutcomeRejectedSanitiser, "public target: fields failed the sanitiser", f)
			return
		}
	}
	h.submit(w, r, req, maxBody)
}

// checkTarget resolves the target against the allowlist with no fallback, applies the target's label and evidence rules, and returns its provider's body cap.
func (h *Handler) checkTarget(req *Request) ([]FieldError, bool, int) {
	var e errs
	t, p, err := h.o.Targets.Resolve(req.Target.Target)
	switch {
	case errors.Is(err, issue.ErrUnknownProvider):
		e.add("target", "provider %q is not configured", req.Target.Provider)
		return e, false, 0
	case errors.Is(err, issue.ErrInvalidTarget):
		e.add("target", "is not a valid %s target", req.Target.Provider)
		return e, false, 0
	case err != nil:
		e.add("target", "is not in the allowlist")
		return e, false, 0
	}
	req.Target.Target = t
	private := h.o.Targets.Private(t)
	caps := p.Capabilities()
	if len(req.Evidence) > 0 && !private {
		e.add("evidence", "is only accepted for private targets")
	}
	if len(req.Labels) > 0 && !caps.Labels {
		e.add("labels", "provider %s does not support labels", t.Provider)
	}
	for i, l := range req.Labels {
		canon, ok := h.labels[strings.ToLower(l)]
		if !ok {
			e.add(fmt.Sprintf("labels[%d]", i), "is not an allowed label")
			continue
		}
		req.Labels[i] = canon
	}
	return e, private, caps.MaxBody
}

func (h *Handler) submit(w http.ResponseWriter, r *http.Request, req Request, maxBody int) {
	canon, err := json.Marshal(req)
	if err != nil {
		h.reject(w, http.StatusInternalServerError, OutcomeError, "request could not be encoded", nil)
		return
	}
	sum := sha256.Sum256(canon)
	ref, err := h.o.NewRef()
	if err != nil {
		h.reject(w, http.StatusInternalServerError, OutcomeError, "reference could not be generated", nil)
		return
	}
	title, body := req.render(ref)
	if maxBody > 0 && utf8.RuneCountInString(body) > maxBody {
		field := "body"
		if len(req.Evidence) > 0 {
			field = "evidence"
		}
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, "invalid request", []FieldError{{Field: field, Message: fmt.Sprintf("makes the rendered issue body longer than %d characters", maxBody)}})
		return
	}
	st, out, err := h.o.Store.Submit(r.Context(), Submission{
		Key: req.IdempotencyKey, Hash: hex.EncodeToString(sum[:]), Ref: ref, Target: req.Target.Target,
		Title: title, Body: body, Labels: req.Labels, IncidentRef: req.IncidentRef,
	})
	switch {
	case errors.Is(err, ErrUnknownIncidentRef):
		h.reject(w, http.StatusBadRequest, OutcomeInvalid, "invalid request", []FieldError{{Field: "incident_ref", Message: "does not exist"}})
	case err != nil:
		h.o.Log.Warn("issue request not stored")
		h.o.Log.Debug("issue request store error", "err", err)
		h.reject(w, http.StatusServiceUnavailable, OutcomeError, "store failed", nil)
	case out == Conflict:
		h.reject(w, http.StatusConflict, OutcomeConflict, "idempotency_key was already used for a different request", nil)
	case out == Duplicate:
		h.o.Metrics.requests.WithLabelValues(OutcomeDuplicate).Inc()
		writeJSON(w, http.StatusOK, st)
	default:
		h.o.Metrics.requests.WithLabelValues(OutcomeAccepted).Inc()
		h.o.Log.Info("issue request accepted", "ref", st.Ref, "provider", st.Provider, "kind", req.Kind)
		writeJSON(w, http.StatusAccepted, st)
	}
}

func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(w, r) {
		return
	}
	ref := r.PathValue("ref")
	if !issue.RefRE.MatchString(ref) {
		writeJSON(w, http.StatusNotFound, errorBody{Error: "not found"})
		return
	}
	st, found, err := h.o.Store.Lookup(r.Context(), ref)
	switch {
	case err != nil:
		h.o.Log.Debug("issue lookup error", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "store failed"})
	case !found:
		writeJSON(w, http.StatusNotFound, errorBody{Error: "not found"})
	default:
		writeJSON(w, http.StatusOK, st)
	}
}

// ListResponse is the body of GET /api/v1/issues; Next is the before value for the following page.
type ListResponse struct {
	Issues []issue.Summary `json:"issues"`
	Next   string          `json:"next,omitempty"`
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(w, r) {
		return
	}
	f, field, msg := parseList(r.URL.Query())
	if field != "" {
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request", Fields: []FieldError{{Field: field, Message: msg}}})
		return
	}
	ctx, done, err := h.o.Reads.Enter(r.Context())
	var out []issue.Summary
	if err == nil {
		out, err = h.o.Store.List(ctx, f)
	}
	done()
	switch {
	case errors.Is(err, issue.ErrUnknownCursor):
		writeJSON(w, http.StatusBadRequest, errorBody{Error: "invalid request", Fields: []FieldError{{Field: "before", Message: "names no issue"}}})
		return
	case dbread.TimedOut(err):
		h.o.Log.Warn("issue list timed out")
		w.Header().Set("Retry-After", "1")
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "read timed out or too many reads; retry"})
		return
	case err != nil:
		h.o.Log.Warn("issue list failed")
		h.o.Log.Debug("issue list error", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, errorBody{Error: "store failed"})
		return
	}
	resp := ListResponse{Issues: out}
	if len(out) == f.Limit {
		resp.Next = out[len(out)-1].Ref
	}
	writeJSON(w, http.StatusOK, resp)
}

var (
	listParams = []string{"state", "incident", "provider", "closed", "before", "limit"}
	providerRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// parseList rejects unknown and repeated parameters so a typo cannot silently widen the list.
func parseList(q url.Values) (issue.ListFilter, string, string) {
	f := issue.ListFilter{Limit: DefaultLimit}
	for k, vs := range q {
		if !slices.Contains(listParams, k) {
			return f, k, "is not a known parameter"
		}
		if k != "state" && len(vs) > 1 {
			return f, k, "may be given once"
		}
	}
	for _, v := range q["state"] {
		for s := range strings.SplitSeq(v, ",") {
			if s = strings.TrimSpace(s); !issue.ValidState(s) {
				return f, "state", "must be one of " + strings.Join(issue.States, ", ")
			}
			f.States = append(f.States, s)
		}
	}
	if v := q.Get("incident"); v != "" {
		if !issue.IncidentRefRE.MatchString(v) {
			return f, "incident", "must be an incident ref"
		}
		f.IncidentRef = v
	}
	if v := q.Get("provider"); v != "" {
		if !providerRE.MatchString(v) {
			return f, "provider", "must be a provider name"
		}
		f.Provider = v
	}
	if v := q.Get("closed"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return f, "closed", "must be true or false"
		}
		f.Closed = &b
	}
	if v := q.Get("before"); v != "" {
		if !issue.RefRE.MatchString(v) {
			return f, "before", "must be an issue ref"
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

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
