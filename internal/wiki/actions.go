package wiki

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	"github.com/IUCLabs/autosre/internal/issue"
	issueapi "github.com/IUCLabs/autosre/internal/issue/api"
	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// maxForm bounds a submitted form; an issue draft with every field of both kinds at its API limit in four-byte
// characters, percent-encoded, stays under it.
const maxForm = 640 << 10

// maxFlashCount bounds the counts a flash may quote, so a crafted link cannot print anything long.
const maxFlashCount = 1_000_000

var (
	draftKeyRE = regexp.MustCompile(`^wiki-[0-9a-f]{32}$`)
	severities = []string{"critical", "high", "medium", "low"}
	// draftable are the states in which a drafted issue can still be released by a person's will_fix.
	draftable = []string{incident.TriageNew, incident.TriageInvestigating, incident.TriageNeedsInfo, incident.TriageWillFix}
)

// move is a triage state a person may set from the incident's current state.
type move struct {
	State        string
	ApproverOnly bool
	NeedsReason  bool
}

// moves lists the states the API would accept from a person; approver-only ones are marked, as the wiki cannot see the right.
func moves(from string) []move {
	person := auth.Actor{Class: auth.ClassHuman}
	approver := auth.Actor{Class: auth.ClassHuman, Approver: true}
	var out []move
	for _, to := range incident.TriageStates {
		if to == from {
			continue
		}
		switch {
		case incident.CheckTransition(from, to, person, "-") == nil:
			out = append(out, move{State: to, NeedsReason: incident.ReasonRequired(to)})
		case incident.CheckTransition(from, to, approver, "-") == nil:
			out = append(out, move{State: to, ApproverOnly: true, NeedsReason: incident.ReasonRequired(to)})
		}
	}
	return out
}

type triageForm struct {
	Reason      string
	DuplicateOf string
}

type issueForm struct {
	Kind, Target, Title, Severity        string
	Problem, Expected, Actual, Reproduce string
	Need, Proposal, Acceptance           string
	Key                                  string
}

// problem is the banner an action that did not happen leaves on the incident page.
type problem struct {
	Heading string
	Message string
	Detail  string
}

// actionView is what an action hands back to the incident page it re-renders.
type actionView struct {
	status  int
	done    url.Values
	problem *problem
	triage  triageForm
	draft   *issueForm
}

func newDraftKey() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return "wiki-" + hex.EncodeToString(b)
}

func defaultDraft(s incidentapi.Suggestion) issueForm {
	return issueForm{Kind: issueapi.KindBug, Target: s.Target, Title: s.Summary, Key: newDraftKey()}
}

// formText undoes the CRLF browsers send for textareas, which the API would refuse as a control character.
func formText(v string) string {
	return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(v, "\r\n", "\n"), "\r", "\n"))
}

// lines splits a one-item-per-line textarea, dropping blank lines.
func lines(v string) []string {
	var out []string
	for l := range strings.SplitSeq(v, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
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

// beginAction checks the ref, then the form as beginForm does; it returns the ID token and the ref.
func (h *Handler) beginAction(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	ref := r.PathValue("ref")
	if !incident.RefRE.MatchString(ref) {
		if _, ok := h.requireUser(w, r); ok {
			h.fail(w, http.StatusNotFound, "Not found", "There is no incident with that reference.", "", 0)
		}
		return "", "", false
	}
	tok, ok := h.beginForm(w, r, "/incidents/"+ref, "incident")
	return tok, ref, ok
}

// beginForm checks the user token, the form's size and its CSRF token, refusing with no API call; back is the page the
// form came from, named what in the refusal. It returns the ID token.
func (h *Handler) beginForm(w http.ResponseWriter, r *http.Request, back, what string) (string, bool) {
	tok, ok := h.requireUser(w, r)
	if !ok {
		return "", false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxForm)
	if err := r.ParseForm(); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			h.fail(w, http.StatusRequestEntityTooLarge, "Form too large", "The form was larger than the wiki accepts.", "", 0)
			return "", false
		}
		h.fail(w, http.StatusBadRequest, "Bad form", "The form could not be read.", "", 0)
		return "", false
	}
	if err := h.o.CSRF.Check(r, subject(tok), r.PostForm.Get("csrf")); err != nil {
		var ce *csrfError
		reason := csrfInvalid
		if errors.As(err, &ce) {
			reason = ce.reason
		}
		h.o.Metrics.csrf.WithLabelValues(reason).Inc()
		h.o.Log.Warn("wiki form rejected", "path", r.URL.Path, "reason", reason)
		msg := "The form could not be verified as one the wiki gave you. Reload the " + what + " and submit it again."
		if reason == csrfExpired {
			msg = "The form is too old. Reload the " + what + " and submit it again."
		}
		h.render(w, "error", http.StatusForbidden, errorPage{Title: "Form rejected", Status: http.StatusForbidden, Heading: "Form rejected",
			Message: msg, Back: back})
		return "", false
	}
	return tok, true
}

func (h *Handler) triageAction(w http.ResponseWriter, r *http.Request) {
	tok, ref, ok := h.beginAction(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	state, expected := strings.TrimSpace(f.Get("state")), strings.TrimSpace(f.Get("expected_state"))
	form := triageForm{Reason: formText(f.Get("reason")), DuplicateOf: strings.TrimSpace(f.Get("duplicate_of"))}
	if msg := checkTriage(ref, state, expected, form); msg != "" {
		h.showIncident(w, r, tok, ref, actionView{status: http.StatusBadRequest, triage: form,
			problem: &problem{Heading: "Triage not sent", Message: msg}})
		return
	}
	req := incidentapi.TriageRequest{State: state, Reason: form.Reason, ExpectedState: expected}
	if state == incident.TriageDuplicate {
		req.DuplicateOf = form.DuplicateOf
	}
	resp, err := h.o.Client.Triage(r.Context(), tok, ref, req)
	if err != nil {
		h.actionFailed(w, r, tok, ref, "triage", err, actionView{triage: form})
		return
	}
	h.o.Metrics.calls.WithLabelValues("triage", "ok").Inc()
	h.o.Log.Info("wiki triage", "ref", ref, "to", state, "changed", resp.Changed)
	q := url.Values{"done": {"triage"}, "to": {state}}
	if resp.Changed {
		q.Set("changed", "1")
	}
	if resp.IssuesReleased > 0 {
		q.Set("released", strconv.FormatInt(resp.IssuesReleased, 10))
	}
	if resp.IssuesCancelled > 0 {
		q.Set("cancelled", strconv.FormatInt(resp.IssuesCancelled, 10))
	}
	http.Redirect(w, r, "/incidents/"+ref+"?"+q.Encode(), http.StatusSeeOther)
}

func checkTriage(ref, state, expected string, f triageForm) string {
	switch {
	case !incident.ValidState(state):
		return "Choose a triage state."
	case expected != "" && !incident.ValidState(expected):
		return "The form names an unknown current state; reload the incident."
	case incident.ReasonRequired(state) && f.Reason == "":
		return state + " needs a reason."
	case utf8.RuneCountInString(f.Reason) > incidentapi.MaxReason:
		return fmt.Sprintf("The reason must be at most %d characters.", incidentapi.MaxReason)
	case !cleanText(f.Reason):
		return "The reason must not contain control or invisible characters."
	case state == incident.TriageDuplicate && f.DuplicateOf == "":
		return "duplicate needs the incident it duplicates."
	case state != incident.TriageDuplicate && f.DuplicateOf != "":
		return "Duplicate of is only used when marking a duplicate; clear it or choose duplicate."
	case f.DuplicateOf != "" && !incident.RefRE.MatchString(f.DuplicateOf):
		return "Duplicate of must be an incident reference: inc- and 16 lower-case hex digits."
	case f.DuplicateOf == ref:
		return "An incident cannot duplicate itself."
	}
	return ""
}

func (h *Handler) issueAction(w http.ResponseWriter, r *http.Request) {
	tok, ref, ok := h.beginAction(w, r)
	if !ok {
		return
	}
	f := r.PostForm
	d := issueForm{
		Kind: strings.TrimSpace(f.Get("kind")), Target: strings.TrimSpace(f.Get("target")), Title: strings.TrimSpace(f.Get("title")),
		Severity: strings.TrimSpace(f.Get("severity")), Key: strings.TrimSpace(f.Get("key")),
		Problem: formText(f.Get("problem")), Expected: formText(f.Get("expected")), Actual: formText(f.Get("actual")),
		Reproduce: formText(f.Get("reproduce")), Need: formText(f.Get("need")), Proposal: formText(f.Get("proposal")),
		Acceptance: formText(f.Get("acceptance")),
	}
	req, msgs := draftRequest(ref, d)
	if len(msgs) > 0 {
		h.showIncident(w, r, tok, ref, actionView{status: http.StatusBadRequest, draft: &d,
			problem: &problem{Heading: "Issue not sent", Message: "Fix the draft and submit it again.", Detail: strings.Join(msgs, "; ")}})
		return
	}
	st, created, err := h.o.Client.SubmitIssue(r.Context(), tok, req)
	if err != nil {
		h.actionFailed(w, r, tok, ref, "issue", err, actionView{draft: &d})
		return
	}
	h.o.Metrics.calls.WithLabelValues("issue", "ok").Inc()
	h.o.Log.Info("wiki issue submitted", "ref", ref, "issue", st.Ref, "state", st.State, "created", created)
	q := url.Values{"done": {"issue"}, "issue": {st.Ref}}
	if !created {
		q.Set("again", "1")
	}
	http.Redirect(w, r, "/incidents/"+ref+"?"+q.Encode(), http.StatusSeeOther)
}

// draftRequest checks the draft's shape and builds the request from the fields its kind uses; the API checks the rest.
func draftRequest(ref string, d issueForm) (issueapi.Request, []string) {
	var msgs []string
	req := issueapi.Request{Kind: d.Kind, Title: d.Title, IdempotencyKey: d.Key, Severity: d.Severity, IncidentRef: ref}
	if d.Kind != issueapi.KindBug && d.Kind != issueapi.KindFeat {
		msgs = append(msgs, "kind: choose bug or feat")
	}
	if t, err := provider.ParseTarget(d.Target); err != nil {
		msgs = append(msgs, "target: must be provider:path, such as github:IUCLabs/argocd-apps")
	} else {
		req.Target = issueapi.Target{Target: t}
	}
	switch {
	case d.Title == "":
		msgs = append(msgs, "title: is required")
	case utf8.RuneCountInString(d.Title) > issueapi.MaxTitle || strings.ContainsAny(d.Title, "\r\n"):
		msgs = append(msgs, fmt.Sprintf("title: must be one line of at most %d characters", issueapi.MaxTitle))
	}
	if d.Severity != "" && !slices.Contains(severities, d.Severity) {
		msgs = append(msgs, "severity: must be one of "+strings.Join(severities, ", "))
	}
	if !draftKeyRE.MatchString(d.Key) {
		msgs = append(msgs, "the form is damaged; reload the incident")
	}
	req.Acceptance = lines(d.Acceptance)
	texts := map[string]string{}
	items := map[string][]string{"acceptance": req.Acceptance}
	switch d.Kind {
	case issueapi.KindBug:
		req.Problem, req.Expected, req.Actual, req.Reproduce = d.Problem, d.Expected, d.Actual, lines(d.Reproduce)
		texts = map[string]string{"problem": req.Problem, "expected": req.Expected, "actual": req.Actual}
		items["reproduce"] = req.Reproduce
	case issueapi.KindFeat:
		req.Need, req.Proposal = d.Need, lines(d.Proposal)
		texts = map[string]string{"need": req.Need}
		items["proposal"] = req.Proposal
	}
	for _, name := range []string{"problem", "expected", "actual", "need"} {
		if utf8.RuneCountInString(texts[name]) > issueapi.MaxText {
			msgs = append(msgs, fmt.Sprintf("%s: must be at most %d characters", name, issueapi.MaxText))
		}
	}
	for _, name := range []string{"reproduce", "proposal", "acceptance"} {
		if len(items[name]) > issueapi.MaxItems {
			msgs = append(msgs, fmt.Sprintf("%s: at most %d lines", name, issueapi.MaxItems))
		}
		if slices.ContainsFunc(items[name], func(it string) bool { return utf8.RuneCountInString(it) > issueapi.MaxItem }) {
			msgs = append(msgs, fmt.Sprintf("%s: each line at most %d characters", name, issueapi.MaxItem))
		}
	}
	return req, msgs
}

// actionFailed puts the API's refusal on the incident page, except a refused sign-in, which gets the sign-in page.
func (h *Handler) actionFailed(w http.ResponseWriter, r *http.Request, tok, ref, page string, err error, v actionView) {
	var ae *APIError
	switch {
	case errors.Is(err, ErrTimeout):
		h.o.Metrics.calls.WithLabelValues(page, "timeout").Inc()
		h.o.Log.Warn("autosre api timed out", "page", page)
		v.status, v.problem = http.StatusGatewayTimeout, &problem{Heading: "autosre is slow",
			Message: "autosre did not answer in time. The change may or may not have been made: check the incident below before trying again."}
	case errors.As(err, &ae):
		if !h.actionAPIError(w, page, ae, &v) {
			return
		}
	case errors.Is(err, context.Canceled) && r.Context().Err() != nil:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Debug("wiki request cancelled", "page", page)
		return
	default:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Warn("autosre api unreachable", "page", page)
		h.o.Log.Debug("autosre api error", "page", page, "err", err)
		v.status, v.problem = http.StatusBadGateway, &problem{Heading: "autosre unreachable",
			Message: "The wiki could not get an answer from autosre. The change may or may not have been made: check the incident below before trying again."}
	}
	h.showIncident(w, r, tok, ref, v)
}

// actionAPIError fills v from an API refusal; false means it already answered, with the sign-in or not-found page.
func (h *Handler) actionAPIError(w http.ResponseWriter, page string, ae *APIError, v *actionView) bool {
	what := "move"
	if page == "issue" {
		what = "issue"
	}
	switch ae.Status {
	case http.StatusUnauthorized:
		h.apiError(w, page, ae, "")
		return false
	case http.StatusNotFound:
		if page != "issue" {
			h.apiError(w, page, ae, "")
			return false
		}
		h.o.Metrics.calls.WithLabelValues(page, "not_found").Inc()
		v.status, v.problem = http.StatusNotFound, &problem{Heading: "No issue API", Message: "autosre has no issue provider configured, so it takes no issues."}
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		h.o.Metrics.calls.WithLabelValues(page, "invalid").Inc()
		msg := "autosre did not accept the " + what + "."
		if ae.Status == http.StatusUnprocessableEntity {
			msg = "The target is public and some text failed autosre's scrub: remove hostnames, addresses, links, mentions and tokens."
		}
		v.status, v.problem = ae.Status, &problem{Heading: "Not accepted", Message: msg, Detail: ae.Message}
	case http.StatusForbidden:
		h.o.Metrics.calls.WithLabelValues(page, "forbidden").Inc()
		msg := "autosre does not permit your account to submit issues."
		if page != "issue" {
			msg = "autosre does not permit your account to make this move. will_fix, wont_fix and fixed, and reopening wont_fix, need approver rights."
		}
		v.status, v.problem = http.StatusForbidden, &problem{Heading: "Not permitted", Message: msg, Detail: ae.Message}
	case http.StatusConflict:
		h.o.Metrics.calls.WithLabelValues(page, "conflict").Inc()
		msg := "autosre refused the move from the incident's current state."
		if strings.HasPrefix(ae.Message, "expected_state:") {
			msg = "The incident changed since you loaded it. Check its state and timeline below, then try again."
		}
		if page == "issue" {
			msg = "This draft was already submitted with different text. Submitting again files it as a new issue."
			if v.draft != nil {
				v.draft.Key = newDraftKey()
			}
		}
		v.status, v.problem = http.StatusConflict, &problem{Heading: "Conflict", Message: msg, Detail: ae.Message}
	case http.StatusServiceUnavailable:
		outcome, msg := "error", "autosre could not take the "+what+" right now. Try again shortly."
		switch {
		case ae.Message == auth.ErrUnavailable.Error():
			outcome, msg = "idp_unavailable", "autosre could not reach the identity provider to check your sign-in, so it made no change. Try again shortly."
		case ae.RetryAfter > 0:
			outcome = "busy"
		}
		h.o.Metrics.calls.WithLabelValues(page, outcome).Inc()
		h.o.Log.Warn("autosre api unavailable", "page", page, "outcome", outcome)
		v.status, v.problem = http.StatusServiceUnavailable, &problem{Heading: "autosre unavailable", Message: msg}
	default:
		h.o.Metrics.calls.WithLabelValues(page, "error").Inc()
		h.o.Log.Warn("autosre api error", "page", page, "status", ae.Status)
		v.status, v.problem = http.StatusBadGateway, &problem{Heading: "autosre error", Message: "autosre could not answer this request.", Detail: ae.Message}
	}
	return true
}

// flash rebuilds the result of an action from the redirect's query, but only when the incident as just read bears it
// out, so a crafted link cannot claim a move or an issue that did not happen.
func flash(q url.Values, d incidentapi.DetailResponse) string {
	count := func(k string) int {
		n, err := strconv.Atoi(q.Get(k))
		if err != nil || n < 0 || n > maxFlashCount {
			return 0
		}
		return n
	}
	switch q.Get("done") {
	case "triage":
		to := q.Get("to")
		if !incident.ValidState(to) || to != d.Incident.TriageState {
			return ""
		}
		if q.Get("changed") != "1" {
			return "Already " + to + "; nothing changed."
		}
		msg := "Moved to " + to + "."
		if n := count("released"); n > 0 {
			msg += fmt.Sprintf(" Released %d held issue(s) to the writer.", n)
		}
		if n := count("cancelled"); n > 0 {
			msg += fmt.Sprintf(" Cancelled %d held issue(s).", n)
		}
		return msg
	case "issue":
		ref := q.Get("issue")
		i := slices.IndexFunc(d.Issues, func(is issue.Summary) bool { return is.Ref == ref })
		if !issue.RefRE.MatchString(ref) || i < 0 {
			return ""
		}
		state := d.Issues[i].State
		switch {
		case q.Get("again") == "1":
			return "Issue " + ref + " was already submitted from this form (" + state + "); nothing new was filed."
		case state == "held":
			return "Issue " + ref + " stored and held until the incident is set will_fix."
		default:
			return "Issue " + ref + " queued for its provider (" + state + ")."
		}
	}
	return ""
}
