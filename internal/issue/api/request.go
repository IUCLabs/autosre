// Package api is autosre's typed issue API: callers such as LLM personas send
// structured fields, and autosre validates, sanitises, renders and files the issue.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Limits on request fields.
const (
	MaxTitle       = 120
	MaxText        = 4000
	MaxItems       = 20
	MaxItem        = 500
	MaxEvidence    = 2000
	MaxLabels      = 5
	MaxKey         = 128
	KindBug        = "bug"
	KindFeat       = "feat"
	maxRequestBody = 256 << 10
)

var (
	keyRE      = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	severities = []string{"critical", "high", "medium", "low"}
)

// Target is the request's target: "provider:path", a bare "owner/repo" meaning GitHub, or {"provider": ..., "repo": ...}.
type Target struct {
	provider.Target
	set bool
}

func (t *Target) UnmarshalJSON(b []byte) error {
	t.set = !bytes.Equal(bytes.TrimSpace(b), []byte("null"))
	if !t.set {
		return nil
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		pt, err := provider.ParseTarget(s)
		if err != nil {
			return &fieldErr{"target", err.Error()}
		}
		t.Target = pt
		return nil
	}
	var o struct {
		Provider string `json:"provider"`
		Repo     string `json:"repo"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&o); err != nil {
		return &fieldErr{"target", "must be \"provider:path\" or {\"provider\", \"repo\"}"}
	}
	pt, err := provider.NewTarget(strings.TrimSpace(o.Provider), strings.TrimSpace(o.Repo))
	if err != nil {
		return &fieldErr{"target", err.Error()}
	}
	t.Target = pt
	return nil
}

func (t Target) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

type fieldErr struct{ field, msg string }

func (e *fieldErr) Error() string { return e.field + ": " + e.msg }

// Request is the body of POST /api/v1/issues.
type Request struct {
	Kind           string `json:"kind"`
	Target         Target `json:"target"`
	Title          string `json:"title"`
	IdempotencyKey string `json:"idempotency_key"`

	Problem    string   `json:"problem,omitempty"`
	Expected   string   `json:"expected,omitempty"`
	Actual     string   `json:"actual,omitempty"`
	Reproduce  []string `json:"reproduce,omitempty"`
	Need       string   `json:"need,omitempty"`
	Proposal   []string `json:"proposal,omitempty"`
	Acceptance []string `json:"acceptance,omitempty"`

	Severity    string   `json:"severity,omitempty"`
	Labels      []string `json:"labels,omitempty"`
	IncidentRef string   `json:"incident_ref,omitempty"`
	Evidence    []string `json:"evidence,omitempty"`
}

// FieldError names a field and what is wrong with it; it never repeats the field's value.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type errs []FieldError

func (e *errs) add(field, format string, a ...any) {
	*e = append(*e, FieldError{Field: field, Message: fmt.Sprintf(format, a...)})
}

// decode reads one JSON object, rejecting unknown fields and trailing data.
func decode(b []byte) (Request, []FieldError) {
	var r Request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil {
		var fe *fieldErr
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &fe):
			return r, []FieldError{{Field: fe.field, Message: fe.msg}}
		case errors.As(err, &te) && te.Field != "":
			return r, []FieldError{{Field: te.Field, Message: "has the wrong type"}}
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			return r, []FieldError{{Field: strings.Trim(strings.TrimPrefix(err.Error(), "json: unknown field "), `"`), Message: "is not a known field"}}
		}
		return r, []FieldError{{Field: "body", Message: "must be one JSON object"}}
	}
	if dec.More() {
		return r, []FieldError{{Field: "body", Message: "has data after the JSON object"}}
	}
	return r, nil
}

// normalise trims surrounding space so equal requests hash equal.
func (r *Request) normalise() {
	for _, s := range []*string{&r.Kind, &r.Title, &r.IdempotencyKey, &r.Problem, &r.Expected, &r.Actual, &r.Need, &r.Severity, &r.IncidentRef} {
		*s = strings.TrimSpace(*s)
	}
	for _, l := range []*[]string{&r.Reproduce, &r.Proposal, &r.Acceptance, &r.Labels, &r.Evidence} {
		for i := range *l {
			(*l)[i] = strings.TrimSpace((*l)[i])
		}
	}
}

// validate checks shape and limits; target allowlisting, labels and evidence need config and are checked by the handler.
func (r *Request) validate() []FieldError {
	var e errs
	switch r.Kind {
	case KindBug, KindFeat:
	case "":
		e.add("kind", "is required")
	default:
		e.add("kind", "must be bug or feat")
	}
	if !r.Target.set {
		e.add("target", "is required")
	}
	switch {
	case r.Title == "":
		e.add("title", "is required")
	case utf8.RuneCountInString(r.Title) > MaxTitle:
		e.add("title", "must be at most %d characters", MaxTitle)
	default:
		checkChars(&e, "title", r.Title, false)
	}
	if r.IdempotencyKey == "" {
		e.add("idempotency_key", "is required")
	} else if !keyRE.MatchString(r.IdempotencyKey) {
		e.add("idempotency_key", "must be 1 to %d of A-Z a-z 0-9 . _ : -", MaxKey)
	}

	bug, feat := r.Kind == KindBug, r.Kind == KindFeat
	for _, f := range []struct {
		name string
		v    string
		want bool
	}{{"problem", r.Problem, bug}, {"expected", r.Expected, bug}, {"actual", r.Actual, bug}, {"need", r.Need, feat}} {
		text(&e, f.name, f.v, f.want, r.Kind)
	}
	for _, f := range []struct {
		name string
		v    []string
		want bool
	}{{"reproduce", r.Reproduce, bug}, {"proposal", r.Proposal, feat}, {"acceptance", r.Acceptance, bug || feat}} {
		list(&e, f.name, f.v, f.want, r.Kind)
	}

	if r.Severity != "" && !slices.Contains(severities, r.Severity) {
		e.add("severity", "must be one of %s", strings.Join(severities, ", "))
	}
	if len(r.Labels) > MaxLabels {
		e.add("labels", "must have at most %d items", MaxLabels)
	}
	seen := map[string]bool{}
	for i, l := range r.Labels {
		if seen[strings.ToLower(l)] {
			e.add(fmt.Sprintf("labels[%d]", i), "is repeated")
		}
		seen[strings.ToLower(l)] = true
	}
	switch {
	case r.IncidentRef == "" && bug:
		e.add("incident_ref", "is required for kind bug")
	case r.IncidentRef != "" && !issue.IncidentRefRE.MatchString(r.IncidentRef):
		e.add("incident_ref", "must be inc- followed by 16 lower-case hex digits")
	}
	if r.Evidence != nil {
		if len(r.Evidence) == 0 || len(r.Evidence) > MaxItems {
			e.add("evidence", "must have 1 to %d items", MaxItems)
		}
		for i, it := range r.Evidence {
			f := fmt.Sprintf("evidence[%d]", i)
			switch {
			case it == "":
				e.add(f, "must not be empty")
			case utf8.RuneCountInString(it) > MaxEvidence:
				e.add(f, "must be at most %d characters", MaxEvidence)
			default:
				checkChars(&e, f, it, true)
			}
		}
	}
	return e
}

func text(e *errs, name, v string, want bool, kind string) {
	switch {
	case !want && v != "":
		e.add(name, "is not used for kind %s", kindName(kind))
	case !want:
	case v == "":
		e.add(name, "is required for kind %s", kind)
	case utf8.RuneCountInString(v) > MaxText:
		e.add(name, "must be at most %d characters", MaxText)
	default:
		checkChars(e, name, v, true)
	}
}

func list(e *errs, name string, v []string, want bool, kind string) {
	switch {
	case !want && v != nil:
		e.add(name, "is not used for kind %s", kindName(kind))
		return
	case !want:
		return
	case len(v) == 0:
		e.add(name, "is required for kind %s", kind)
		return
	case len(v) > MaxItems:
		e.add(name, "must have at most %d items", MaxItems)
		return
	}
	for i, it := range v {
		f := fmt.Sprintf("%s[%d]", name, i)
		switch {
		case it == "":
			e.add(f, "must not be empty")
		case utf8.RuneCountInString(it) > MaxItem:
			e.add(f, "must be at most %d characters", MaxItem)
		default:
			checkChars(e, f, it, false)
		}
	}
}

func kindName(kind string) string {
	if kind == "" {
		return "unset"
	}
	return kind
}

// checkChars refuses control and invisible format characters, line breaks where one line is expected, and anything that could pass for the hidden marker.
func checkChars(e *errs, field, v string, multiline bool) {
	for _, r := range v {
		if r == '\n' && multiline || r == '\t' {
			continue
		}
		if r == '\n' || r == '\r' {
			e.add(field, "must be a single line")
			return
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			e.add(field, "must not contain control or invisible characters")
			return
		}
	}
	if issue.ForgesMarker(v) {
		e.add(field, "must not contain HTML comments or the issue marker")
	}
}

var rulePhrases = map[string]string{
	issue.RuleURL:      "a URL",
	issue.RuleEmail:    "an email address",
	issue.RuleMention:  "a mention",
	issue.RuleIP:       "an IP address",
	issue.RuleHostname: "a hostname",
	issue.RuleToken:    "a token",
	issue.RuleHTML:     "an HTML tag",
	issue.RuleIssueRef: "an issue reference",
}

// scrubbed runs the public scrub on every text field a public target would show.
func (r *Request) scrubbed() []FieldError {
	var e errs
	check := func(field, v string) {
		if rule := issue.Scrub(v); rule != "" {
			phrase, ok := rulePhrases[rule]
			if !ok {
				phrase = "a " + strings.ReplaceAll(rule, "_", " ")
			}
			e.add(field, "looks like it contains %s; public targets take no hosts, addresses, links, mentions, issue references or secrets", phrase)
		}
	}
	check("title", r.Title)
	for _, f := range []struct{ name, v string }{{"problem", r.Problem}, {"expected", r.Expected}, {"actual", r.Actual}, {"need", r.Need}} {
		if f.v != "" {
			check(f.name, f.v)
		}
	}
	for _, f := range []struct {
		name string
		v    []string
	}{{"reproduce", r.Reproduce}, {"proposal", r.Proposal}, {"acceptance", r.Acceptance}} {
		for i, it := range f.v {
			check(fmt.Sprintf("%s[%d]", f.name, i), it)
		}
	}
	return e
}

// render is the fixed layout for each kind; evidence is only ever passed for private targets.
func (r *Request) render(ref string) (string, string) {
	head := []string{}
	if r.Severity != "" {
		head = append(head, "**Severity:** "+r.Severity)
	}
	if r.IncidentRef != "" {
		head = append(head, "**Related:** `"+r.IncidentRef+"`")
	}
	head = append(head, "**Reference:** `"+ref+"`")
	sections := []issue.Section{{Text: strings.Join(head, "  \n")}}
	if r.Kind == KindBug {
		sections = append(sections,
			issue.Section{Heading: "Problem", Text: r.Problem},
			issue.Section{Heading: "Expected", Text: r.Expected},
			issue.Section{Heading: "Actual", Text: r.Actual},
			issue.Section{Heading: "Reproduce", Items: r.Reproduce, Ordered: true},
		)
	} else {
		sections = append(sections,
			issue.Section{Heading: "Need", Text: r.Need},
			issue.Section{Heading: "Proposal", Items: r.Proposal},
		)
	}
	sections = append(sections, issue.Section{Heading: "Acceptance", Items: r.Acceptance, Tasks: true})
	if len(r.Evidence) > 0 {
		sections = append(sections, issue.Section{Heading: "Evidence", Items: r.Evidence, Code: true})
	}
	return r.Kind + ": " + r.Title, issue.RenderBody(ref, sections)
}
