// Package issue writes one sanitised GitHub issue per incident, from a fixed
// template, through a GitHub App installation.
package issue

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

const (
	// MarkerPrefix opens the hidden marker; the name is neutral because issues may land in public repos.
	MarkerPrefix = "sre-incident:"
	maxSummary   = 500
)

var (
	refRE       = regexp.MustCompile(`^inc-[0-9a-f]{16}$`)
	alertNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,99}$`)
	repoRE      = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)
	// summaryCharsRE is everything a public summary may contain; anything else drops the whole summary.
	summaryCharsRE = regexp.MustCompile(`^[A-Za-z0-9 ,.;:'()%-]+$`)
	// dottedRE catches hostnames, IPs, URLs and versions; a full stop must be followed by a space or the end.
	dottedRE = regexp.MustCompile(`\.[^\s]`)
)

// severities are the only severity values rendered; anything else shows as unspecified.
var severities = map[string]bool{"critical": true, "error": true, "warning": true, "info": true, "none": true}

// ValidRepo reports whether s is a GitHub owner/name.
func ValidRepo(s string) bool {
	return repoRE.MatchString(s) && !strings.HasSuffix(s, ".git") && !strings.Contains(s, "..")
}

// Marker is the hidden HTML comment that ties an issue to its incident reference.
func Marker(ref string) string { return "<!-- " + MarkerPrefix + ref + " -->" }

// Rendered is a finished title and body.
type Rendered struct {
	Title          string
	Body           string
	SummaryDropped bool
}

// Render builds the issue from static text plus the alert name, a fixed-set severity and a vetted public summary.
// No other label or annotation value reaches the output.
func Render(ref string, labels, annotations map[string]string, summaryKey string) (Rendered, error) {
	if !refRE.MatchString(ref) {
		return Rendered{}, fmt.Errorf("incident reference has an unexpected format")
	}
	name := labels["alertname"]
	if !alertNameRE.MatchString(name) {
		name = ""
	}
	sev := strings.ToLower(labels["severity"])
	if !severities[sev] {
		sev = "unspecified"
	}
	summary, dropped := "", false
	if raw := strings.TrimSpace(annotations[summaryKey]); raw != "" && summaryKey != "" {
		summary = SanitiseSummary(raw, labels)
		dropped = summary == ""
	}

	title := "Alert fired"
	if name != "" {
		title = "Alert: " + name
	}
	var b strings.Builder
	b.WriteString(Marker(ref) + "\n")
	if name != "" {
		b.WriteString("**Alert:** `" + name + "`  \n")
	} else {
		b.WriteString("**Alert:** unnamed  \n")
	}
	b.WriteString("**Severity:** " + sev + "  \n")
	b.WriteString("**Reference:** `" + ref + "`\n\n")
	if summary != "" {
		b.WriteString(summary + "\n\n")
	}
	b.WriteString("This issue was opened automatically when the alert fired. It is built from a fixed template and holds no label values, hostnames or links; the full alert is kept privately under the reference above.\n")
	return Rendered{Title: title, Body: b.String(), SummaryDropped: dropped}, nil
}

// SanitiseSummary returns the summary when it is plain prose, or "" when it could carry a label value, hostname, address, link, mention or markup.
// It fails closed: a rule template that expands a label must not leak it into a public issue.
func SanitiseSummary(s string, labels map[string]string) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" || len(s) > maxSummary || !summaryCharsRE.MatchString(s) || dottedRE.MatchString(s) {
		return ""
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if hasLetter(w) && hasDigit(w) {
			return ""
		}
	}
	lower := strings.ToLower(s)
	for k, v := range labels {
		// The alert name and severity are rendered anyway, but only when they pass their own checks.
		if (k == "alertname" && alertNameRE.MatchString(v)) || (k == "severity" && severities[strings.ToLower(v)]) {
			continue
		}
		if v = strings.ToLower(strings.TrimSpace(v)); len(v) >= 3 && strings.Contains(lower, v) {
			return ""
		}
	}
	return s
}

func hasLetter(s string) bool { return strings.IndexFunc(s, unicode.IsLetter) >= 0 }
func hasDigit(s string) bool  { return strings.IndexFunc(s, unicode.IsDigit) >= 0 }

// Fallback reasons, also the values of the repo_fallback metric's reason label.
const (
	FallbackMissing    = "missing"
	FallbackInvalid    = "invalid"
	FallbackNotAllowed = "not_allowed"
)

// Router picks the target repo from a rule annotation, falling back to the default when it is absent or not allowlisted.
type Router struct {
	annotation string
	def        string
	allowed    map[string]string
}

// NewRouter builds a Router; the default is always allowed.
func NewRouter(annotation, def string, allowed []string) (Router, error) {
	if !ValidRepo(def) {
		return Router{}, fmt.Errorf("default repo must be owner/name")
	}
	r := Router{annotation: annotation, def: def, allowed: map[string]string{strings.ToLower(def): def}}
	for i, a := range allowed {
		if !ValidRepo(a) {
			return Router{}, fmt.Errorf("allowed repo %d must be owner/name", i)
		}
		r.allowed[strings.ToLower(a)] = a
	}
	return r, nil
}

// Route returns the repo to write to and, when it fell back, why.
func (r Router) Route(annotations map[string]string) (string, string) {
	v := strings.TrimSpace(annotations[r.annotation])
	switch {
	case v == "":
		return r.def, FallbackMissing
	case !ValidRepo(v):
		return r.def, FallbackInvalid
	}
	// The configured spelling is used, so a case variant in a rule cannot fork the marker search.
	if canon, ok := r.allowed[strings.ToLower(v)]; ok {
		return canon, ""
	}
	return r.def, FallbackNotAllowed
}
