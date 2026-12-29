// Package wiki is autosre's web UI: server-rendered pages and triage forms over
// the autosre API, called as the wiki's delegate on behalf of the signed-in person.
package wiki

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/redact"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

// staticAssets are the only files served under /static/, by name and content type.
var staticAssets = map[string]string{
	"queue.js":                             "text/javascript; charset=utf-8",
	"style.css":                            "text/css; charset=utf-8",
	"theme.js":                             "text/javascript; charset=utf-8",
	"vendor/bootstrap-5.3.9.min.css":       "text/css; charset=utf-8",
	"vendor/bootstrap-5.3.9.bundle.min.js": "text/javascript; charset=utf-8",
	"wiki.js":                              "text/javascript; charset=utf-8",
}

// immutableCache is sent for an asset requested with its current version, which changes with its content.
const immutableCache = "public, max-age=31536000, immutable"

// SecurityHeaders go on every wiki response: only the wiki's own script files, no inline script, no framing, no third-party anything.
var SecurityHeaders = map[string]string{
	"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
	"X-Content-Type-Options":  "nosniff",
	"X-Frame-Options":         "DENY",
	"Referrer-Policy":         "same-origin",
	"Cache-Control":           "no-store",
}

// pageSize is how many rows a list page asks the API for.
const pageSize = "50"

// maxUserToken bounds the forwarded ID token; Authentik's are a few KiB.
const maxUserToken = 16 << 10

// maxBusyRetry caps the retry hint the busy page passes on.
const maxBusyRetry = 60

// unavailableRetry is how often a page refreshes while autosre cannot check sign-ins or read its store.
const unavailableRetry = 30

// signOutPath is oauth2-proxy's sign-out, which clears its session so the next page signs in afresh.
const signOutPath = "/oauth2/sign_out?rd=/"

var (
	incidentParams = []string{"q", "state", "open", "alert_status", "label", "before"}
	issueParams    = []string{"state", "incident", "provider", "closed", "before"}
	repeatable     = []string{"state", "label"}
)

// Metrics are the wiki's collectors.
type Metrics struct {
	calls *prometheus.CounterVec
	csrf  *prometheus.CounterVec
}

// NewMetrics registers the wiki collectors on reg.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	m := &Metrics{
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_wiki_api_calls_total",
			Help: "Calls from the wiki to the autosre API, by page and outcome (ok, busy, idp_unavailable, timeout, unauthorized, forbidden, not_found, invalid, conflict, error).",
		}, []string{"page", "outcome"}),
		csrf: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "autosre_wiki_forms_rejected_total",
			Help: "Form submissions the wiki refused before calling the API, by reason (cross_origin, missing, invalid, expired, no_subject).",
		}, []string{"reason"}),
	}
	reg.MustRegister(m.calls, m.csrf)
	for _, r := range csrfReasons {
		m.csrf.WithLabelValues(r)
	}
	return m
}

// Options configures a Handler.
type Options struct {
	Client  *Client
	CSRF    *CSRF
	Metrics *Metrics
	Log     *slog.Logger
}

// Handler serves the wiki pages.
type Handler struct {
	o          Options
	pages      map[string]*template.Template
	assets     map[string]asset
	runRenders chan struct{}
}

type asset struct {
	body    []byte
	ctype   string
	version string
}

func loadAssets() (map[string]asset, error) {
	out := make(map[string]asset, len(staticAssets))
	for name, ctype := range staticAssets {
		body, err := staticFS.ReadFile("static/" + name)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(body)
		out[name] = asset{body: body, ctype: ctype, version: hex.EncodeToString(sum[:6])}
	}
	return out, nil
}

// assetURL is the versioned URL of an allowlisted asset, for templates.
func (h *Handler) assetURL(name string) (string, error) {
	a, ok := h.assets[name]
	if !ok {
		return "", fmt.Errorf("no static asset %q", name)
	}
	return "/static/" + name + "?v=" + a.version, nil
}

// serveAsset caches immutably only for the current version, so a stale or guessed ?v= is never pinned.
func (h *Handler) serveAsset(name string) http.Handler {
	a := h.assets[name]
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") == a.version {
			w.Header().Set("Cache-Control", immutableCache)
		}
		w.Header().Set("Content-Type", a.ctype)
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(a.body))
	})
}

// NewHandler parses the embedded templates.
func NewHandler(o Options) (*Handler, error) {
	if o.Client == nil || o.CSRF == nil || o.Metrics == nil {
		return nil, errors.New("wiki needs a client, a csrf signer and metrics")
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	assets, err := loadAssets()
	if err != nil {
		return nil, err
	}
	h := &Handler{o: o, pages: map[string]*template.Template{}, assets: assets, runRenders: make(chan struct{}, maxRunRenders)}
	for _, p := range []string{"incidents", "incident", "issues", "queue", "run", "error"} {
		t, err := template.New("layout.html").Funcs(funcs).Funcs(template.FuncMap{"asset": h.assetURL}).ParseFS(templateFS, "templates/layout.html", "templates/"+p+".html")
		if err != nil {
			return nil, err
		}
		h.pages[p] = t
	}
	return h, nil
}

// Register mounts the pages on anything with a ServeMux-style Handle.
func (h *Handler) Register(handle func(pattern string, handler http.Handler)) {
	handle("GET /{$}", secure(http.RedirectHandler("/incidents", http.StatusSeeOther)))
	for name := range h.assets {
		handle("GET /static/"+name, secure(h.serveAsset(name)))
	}
	handle("GET /incidents", secure(http.HandlerFunc(h.incidents)))
	handle("GET /incidents/{ref}", secure(http.HandlerFunc(h.incident)))
	handle("GET /incidents/{ref}/runs/{run_id}", secure(http.HandlerFunc(h.run)))
	handle("GET /incidents/{ref}/runs/{run_id}/transcript.txt", secure(http.HandlerFunc(h.transcriptText)))
	handle("POST /incidents/{ref}/triage", secure(http.HandlerFunc(h.triageAction)))
	handle("POST /incidents/{ref}/issues", secure(http.HandlerFunc(h.issueAction)))
	handle("GET /issues", secure(http.HandlerFunc(h.issues)))
	handle("GET "+queuePath, secure(http.HandlerFunc(h.queue)))
	handle("POST "+queueMovePath, secure(http.HandlerFunc(h.queueMove)))
	handle("/", secure(http.HandlerFunc(h.notFound)))
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range SecurityHeaders {
			w.Header().Set(k, v)
		}
		next.ServeHTTP(w, r)
	})
}

var funcs = template.FuncMap{
	"ts": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"tsp": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"signOut":    func() string { return signOutPath },
	"backName":   backName,
	"ago":        ago,
	"sevClass":   sevClass,
	"runClass":   runClass,
	"has":        func(s []string, v string) bool { return slices.Contains(s, v) },
	"severities": func() []string { return severities },
	"title":      alertTitle,
	"shown":      redact.Escape,
	"ms":         ms,
	"usd":        usd,
	"tokens":     tokens,
}

func alertTitle(labels map[string]string) string {
	if n := labels["alertname"]; n != "" {
		return n
	}
	return "(no alertname)"
}

// userToken is the person's Authentik ID token, which oauth2-proxy's --pass-authorization-header puts in Authorization.
func userToken(r *http.Request) string {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	tok = strings.TrimSpace(tok)
	if !ok || tok == "" || len(tok) > maxUserToken || strings.ContainsFunc(tok, func(c rune) bool { return c <= ' ' || c > '~' }) {
		return ""
	}
	return tok
}

// forward keeps the known, non-empty parameters, so an empty form field never reaches the API as a filter.
func forward(q url.Values, known []string) url.Values {
	out := url.Values{}
	for _, k := range known {
		for _, v := range q[k] {
			if v = strings.TrimSpace(v); v == "" {
				continue
			}
			out.Add(k, v)
			if !slices.Contains(repeatable, k) {
				break
			}
		}
	}
	return out
}

// nextURL is built from encoded values only, so it is safe to hand the template as a URL.
func nextURL(path string, q url.Values, next string) template.URL {
	if next == "" {
		return ""
	}
	n := url.Values{}
	for k, vs := range q {
		if k != "limit" {
			n[k] = vs
		}
	}
	n.Set("before", next)
	return template.URL(path + "?" + n.Encode()) //nolint:gosec // every part is url-encoded

}

type listPage struct {
	Title  string
	Nav    string
	Query  url.Values
	States []string
	Next   template.URL
}

type incidentsPage struct {
	listPage
	Incidents []incident.View
}

type issuesPage struct {
	listPage
	Issues []issue.Summary
}

type incidentPage struct {
	Title string
	Nav   string
	incidentapi.DetailResponse
	Flash   string
	Problem *problem
	// CSRF signs this page's forms; empty when the ID token has no sub to bind it to.
	CSRF     string
	Moves    []move
	Held     []issue.Summary
	Triage   triageForm
	CanDraft bool
	Draft    issueForm
}

type errorPage struct {
	Title      string
	Nav        string
	Status     int
	Heading    string
	Message    string
	Detail     string
	RetryAfter int
	SignOut    string
	Back       string
}

func (h *Handler) incidents(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	q := forward(r.URL.Query(), incidentParams)
	api := cloneWithLimit(q)
	resp, err := h.o.Client.ListIncidents(r.Context(), tok, api)
	if err != nil {
		h.apiFailed(w, r, "incidents", err)
		return
	}
	h.o.Metrics.calls.WithLabelValues("incidents", "ok").Inc()
	h.render(w, "incidents", http.StatusOK, incidentsPage{
		listPage:  listPage{Title: "Incidents", Nav: "incidents", Query: q, States: incident.TriageStates, Next: nextURL("/incidents", q, resp.Next)},
		Incidents: resp.Incidents,
	})
}

func (h *Handler) incident(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	ref := r.PathValue("ref")
	if !incident.RefRE.MatchString(ref) {
		h.fail(w, http.StatusNotFound, "Not found", "There is no incident with that reference.", "", 0)
		return
	}
	h.showIncident(w, r, tok, ref, actionView{done: r.URL.Query()})
}

// showIncident renders the incident with its forms, refilled and with a banner when an action did not happen.
func (h *Handler) showIncident(w http.ResponseWriter, r *http.Request, tok, ref string, v actionView) {
	resp, err := h.o.Client.Incident(r.Context(), tok, ref)
	if err != nil {
		h.apiFailed(w, r, "incident", err)
		return
	}
	h.o.Metrics.calls.WithLabelValues("incident", "ok").Inc()
	state := resp.Incident.TriageState
	p := incidentPage{
		Title: resp.Incident.Ref, Nav: "incidents", DetailResponse: resp,
		Flash: flash(v.done, resp), Problem: v.problem, CSRF: h.o.CSRF.Token(subject(tok)), Moves: moves(state), Triage: v.triage,
		CanDraft: slices.Contains(draftable, state),
	}
	for _, is := range resp.Issues {
		if is.State == "held" {
			p.Held = append(p.Held, is)
		}
	}
	if v.draft != nil {
		p.Draft = *v.draft
	} else {
		p.Draft = defaultDraft(resp.Suggested)
	}
	status := v.status
	if status == 0 {
		status = http.StatusOK
	}
	h.render(w, "incident", status, p)
}

func (h *Handler) issues(w http.ResponseWriter, r *http.Request) {
	tok, ok := h.requireUser(w, r)
	if !ok {
		return
	}
	q := forward(r.URL.Query(), issueParams)
	resp, err := h.o.Client.ListIssues(r.Context(), tok, cloneWithLimit(q))
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		h.o.Metrics.calls.WithLabelValues("issues", "not_found").Inc()
		h.fail(w, http.StatusNotFound, "No issue list", "autosre has no issue provider configured, so it serves no issue list.", "", 0)
		return
	}
	if err != nil {
		h.apiFailed(w, r, "issues", err)
		return
	}
	h.o.Metrics.calls.WithLabelValues("issues", "ok").Inc()
	h.render(w, "issues", http.StatusOK, issuesPage{
		listPage: listPage{Title: "Issues", Nav: "issues", Query: q, States: issue.States, Next: nextURL("/issues", q, resp.Next)},
		Issues:   resp.Issues,
	})
}

func (h *Handler) notFound(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		h.fail(w, http.StatusMethodNotAllowed, "Method not allowed", "Changes go through the forms on an incident page.", "", 0)
		return
	}
	h.fail(w, http.StatusNotFound, "Not found", "There is no page here.", "", 0)
}

func cloneWithLimit(q url.Values) url.Values {
	out := url.Values{}
	for k, vs := range q {
		out[k] = slices.Clone(vs)
	}
	out.Set("limit", pageSize)
	return out
}

// requireUser refuses a request with no ID token before calling autosre, which would refuse a delegate read without one.
func (h *Handler) requireUser(w http.ResponseWriter, r *http.Request) (string, bool) {
	tok := userToken(r)
	if tok == "" {
		h.o.Log.Info("wiki request without a user token", "path", r.URL.Path)
		w.Header().Set("WWW-Authenticate", `Bearer realm="autosre-wiki"`)
		h.fail(w, http.StatusUnauthorized, "Sign-in required",
			"This request carried no identity token. Open the wiki through its sign-in proxy.", "", 0)
		return "", false
	}
	return tok, true
}

func (h *Handler) apiFailed(w http.ResponseWriter, r *http.Request, page string, err error) {
	var ae *APIError
	switch {
	case errors.Is(err, ErrTimeout):
		h.o.Metrics.calls.WithLabelValues(page, "timeout").Inc()
		h.o.Log.Warn("autosre api timed out", "page", page)
		h.fail(w, http.StatusGatewayTimeout, "autosre is slow", "autosre did not answer in time. Try again in a moment.", "", 0)
	case errors.As(err, &ae):
		back := ""
		switch {
		case r.Method == http.MethodPost && r.URL.Path == queueMovePath:
			back = queuePath
		case r.Method == http.MethodPost:
			back = "/incidents/" + r.PathValue("ref")
		}
		h.apiError(w, page, ae, back)
	case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Debug("wiki request cancelled", "page", page)
	default:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Warn("autosre api unreachable", "page", page)
		h.o.Log.Debug("autosre api error", "page", page, "err", err)
		h.fail(w, http.StatusBadGateway, "autosre unreachable", "The wiki could not read from autosre.", "", 0)
	}
}

// apiError answers an API refusal with an error page; after a form post, back names the incident and the page does not
// retry itself, as a retry would fetch the action's URL.
func (h *Handler) apiError(w http.ResponseWriter, page string, ae *APIError, back string) {
	retryIn := func(n int) int {
		if back != "" {
			return 0
		}
		return n
	}
	switch {
	case ae.Status == http.StatusServiceUnavailable && ae.RetryAfter > 0:
		h.o.Metrics.calls.WithLabelValues(page, "busy").Inc()
		h.o.Log.Info("autosre api busy", "page", page, "retry_after", ae.RetryAfter)
		retry := min(ae.RetryAfter, maxBusyRetry)
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		msg := "autosre is busy right now; this page retries by itself."
		if back != "" {
			msg = "autosre is busy right now, so the wiki could not show the " + backName(back) + ". Go back to it in a moment."
		}
		h.page(w, http.StatusServiceUnavailable, "autosre is busy", msg, "", retryIn(retry), back)
	case ae.Status == http.StatusServiceUnavailable && ae.Message == auth.ErrUnavailable.Error():
		h.o.Metrics.calls.WithLabelValues(page, "idp_unavailable").Inc()
		h.o.Log.Warn("autosre could not reach the identity provider", "page", page)
		w.Header().Set("Retry-After", strconv.Itoa(unavailableRetry))
		h.page(w, http.StatusServiceUnavailable, "Identity provider unreachable",
			"autosre could not reach the identity provider to check your sign-in. Try again shortly.", "", retryIn(unavailableRetry), back)
	case ae.Status == http.StatusServiceUnavailable:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Warn("autosre api unavailable", "page", page)
		w.Header().Set("Retry-After", strconv.Itoa(unavailableRetry))
		h.page(w, http.StatusServiceUnavailable, "autosre unavailable", "autosre could not answer right now. Try again shortly.", ae.Message, retryIn(unavailableRetry), back)
	case ae.Status == http.StatusUnauthorized:
		// autosre answers 401 alike for an expired or invalid user token and a wrong delegate token.
		h.o.Metrics.calls.WithLabelValues(page, "unauthorized").Inc()
		h.o.Log.Warn("autosre api refused the user token or the wiki's delegate token", "page", page)
		w.Header().Set("WWW-Authenticate", `Bearer realm="autosre-wiki"`)
		h.render(w, "error", http.StatusUnauthorized, errorPage{Title: "Sign-in not accepted", Status: http.StatusUnauthorized,
			Heading: "Sign-in not accepted", SignOut: signOutPath,
			Message: "autosre did not accept your sign-in. Sign in again; if this keeps happening, the wiki's own credentials are wrong."})
	case ae.Status == http.StatusForbidden:
		h.o.Metrics.calls.WithLabelValues(page, "forbidden").Inc()
		h.fail(w, http.StatusForbidden, "Not permitted", "autosre verified your sign-in but does not permit your account.", ae.Message, 0)
	case ae.Status == http.StatusNotFound:
		h.o.Metrics.calls.WithLabelValues(page, "not_found").Inc()
		h.fail(w, http.StatusNotFound, "Not found", "autosre has no such record.", "", 0)
	case ae.Status == http.StatusBadRequest:
		h.o.Metrics.calls.WithLabelValues(page, "invalid").Inc()
		h.fail(w, http.StatusBadRequest, "Invalid search", "autosre did not accept these filters.", ae.Message, 0)
	default:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Warn("autosre api error", "page", page, "status", ae.Status)
		h.fail(w, http.StatusBadGateway, "autosre error", "autosre could not answer this request.", "", 0)
	}
}

// backName names the page a back link leads to.
func backName(back string) string {
	if back == queuePath {
		return "queue"
	}
	return "incident"
}

func (h *Handler) fail(w http.ResponseWriter, status int, heading, msg, detail string, retry int) {
	h.page(w, status, heading, msg, detail, retry, "")
}

func (h *Handler) page(w http.ResponseWriter, status int, heading, msg, detail string, retry int, back string) {
	h.render(w, "error", status, errorPage{Title: heading, Status: status, Heading: heading, Message: msg, Detail: detail, RetryAfter: retry, Back: back})
}

// render executes into a buffer first, so a template error never leaves half a page behind a 200.
func (h *Handler) render(w http.ResponseWriter, page string, status int, data any) {
	var buf bytes.Buffer
	if err := h.pages[page].Execute(&buf, data); err != nil {
		h.o.Log.Error("wiki template failed", "page", page, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// streamHead is how much of a streamed page is held back, so an error early in it still gets a clean 500.
const streamHead = 64 << 10

// renderStreamed writes a page as it executes once past its first streamHead bytes, so a large page is never held
// whole; a template error after that aborts the response, so no client takes half a page for a whole one.
func (h *Handler) renderStreamed(w http.ResponseWriter, page string, status int, data any) {
	sw := &headWriter{w: w, status: status, head: make([]byte, 0, streamHead)}
	if err := h.pages[page].Execute(sw, data); err != nil {
		if sw.err != nil {
			h.o.Log.Debug("wiki page cut short", "page", page, "err", sw.err)
			return
		}
		h.o.Log.Error("wiki template failed", "page", page, "err", err)
		if !sw.started {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		panic(http.ErrAbortHandler)
	}
	_ = sw.start()
}

// headWriter holds back the first streamHead bytes of a page, then sends the headers and passes writes straight on.
type headWriter struct {
	w       http.ResponseWriter
	status  int
	head    []byte
	started bool
	// err is the first failed write to the client, as against a failure of the template.
	err error
}

func (s *headWriter) Write(p []byte) (int, error) {
	if !s.started && len(s.head)+len(p) <= streamHead {
		s.head = append(s.head, p...)
		return len(p), nil
	}
	if err := s.start(); err != nil {
		return 0, err
	}
	n, err := s.w.Write(p)
	if err != nil {
		s.err = err
	}
	return n, err
}

func (s *headWriter) start() error {
	if s.started {
		return s.err
	}
	s.started = true
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.w.WriteHeader(s.status)
	_, s.err = s.w.Write(s.head)
	s.head = nil
	return s.err
}
