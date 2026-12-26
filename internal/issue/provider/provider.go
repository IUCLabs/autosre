// Package provider is the seam between autosre's issue writer and the systems
// that hold issues: GitHub today, a private wiki and others later.
package provider

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// MarkerPrefix opens the hidden marker; the name is neutral because issues may land in public repos.
const MarkerPrefix = "sre-incident:"

// Marker is the hidden HTML comment that ties an issue to its reference, so a lost create can be found again.
func Marker(ref string) string { return "<!-- " + MarkerPrefix + ref + " -->" }

// DefaultProvider is assumed when a target has no provider prefix, so bare owner/repo keeps meaning GitHub.
const DefaultProvider = "github"

// Error stages, also the values of the writer's errors metric stage label.
const (
	StageClaim    = "claim"
	StageToken    = "token"
	StageSearch   = "search"
	StageCreate   = "create"
	StageRecord   = "record"
	StageProvider = "provider"
	StagePoll     = "poll"
)

// Error is a failed provider call; it never carries a response body, which could echo request data.
type Error struct {
	Stage      string
	Status     int
	RetryAfter time.Duration
	// Permanent means resending the same issue cannot succeed, so the writer gives up on it.
	Permanent bool
	Err       error
}

func (e *Error) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("issue provider %s: %v", e.Stage, e.Err)
	}
	return fmt.Sprintf("issue provider %s: status %d", e.Stage, e.Status)
}

func (e *Error) Unwrap() error { return e.Err }

var (
	nameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	pathRE = regexp.MustCompile(`^[A-Za-z0-9._/-]{1,200}$`)
)

// Target is where an issue goes: a provider and a provider-specific path such as owner/repo.
type Target struct {
	Provider string
	Path     string
}

func (t Target) String() string { return t.Provider + ":" + t.Path }

// IsZero reports whether the target is unset.
func (t Target) IsZero() bool { return t.Provider == "" && t.Path == "" }

// ParseTarget reads provider:path, or a bare path meaning the default provider; it checks shape only, not the allowlist.
func ParseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	name, path, ok := strings.Cut(s, ":")
	if !ok {
		name, path = DefaultProvider, s
	}
	return NewTarget(name, path)
}

// NewTarget checks a provider name and path; the provider's own ValidTarget checks the path further.
func NewTarget(name, path string) (Target, error) {
	if !nameRE.MatchString(name) {
		return Target{}, errors.New("provider name must be lower-case letters, digits and dashes")
	}
	if !pathRE.MatchString(path) || strings.HasPrefix(path, "/") || strings.HasSuffix(path, "/") || strings.Contains(path, "//") || strings.Contains(path, "..") {
		return Target{}, errors.New("target path must be a plain relative path")
	}
	return Target{Provider: name, Path: path}, nil
}

// Issue is a finished, sanitised issue; providers may reformat the body but must not add caller text to it.
type Issue struct {
	Ref    string
	Title  string
	Body   string
	Labels []string
}

// Capabilities are what a provider supports.
type Capabilities struct {
	Labels bool
	// Private means every target of the provider is private, so evidence may be written to any of them.
	Private bool
	// MaxBody is the longest issue body in characters the provider accepts; 0 means no limit.
	MaxBody int
}

// Provider creates issues in one system. Implementations own their rate limiting and pacing, and return *Error.
type Provider interface {
	Name() string
	Capabilities() Capabilities
	// ValidTarget checks a target path and returns its canonical spelling.
	ValidTarget(path string) (string, error)
	// Create returns the provider's id for the new issue, such as a GitHub issue number.
	Create(ctx context.Context, path string, in Issue) (string, error)
	// FindByMarker finds an issue created since 'since' whose body holds Marker(ref).
	FindByMarker(ctx context.Context, path, ref string, since time.Time) (string, bool, error)
	// BlockedFor is how long the provider refuses calls after a rate limit; the writer claims none of its rows meanwhile.
	BlockedFor() time.Duration
}

// Status is what a provider reports about one issue.
type Status struct {
	Closed   bool
	ClosedAt time.Time
	// Reason is the provider's close reason, such as completed or not_planned, or ReasonDeleted.
	Reason string
	// BySelf means autosre's own credentials made the close, which the poller ignores: only someone else closing it counts.
	BySelf bool
}

// ReasonDeleted is the close reason of an issue the provider no longer has; it can never be closed, so it counts as closed.
const ReasonDeleted = "deleted"

// StatusReader is implemented by providers whose issues the poller can follow. Like Provider, implementations return
// *Error and report rate limits through BlockedFor.
type StatusReader interface {
	// IssueStatus reports the issue with the provider's id, as Create returned it.
	IssueStatus(ctx context.Context, path, id string) (Status, error)
}

// Registry maps provider names to configured providers.
type Registry struct {
	byName map[string]Provider
}

// NewRegistry rejects duplicate or malformed names.
func NewRegistry(ps ...Provider) (*Registry, error) {
	r := &Registry{byName: map[string]Provider{}}
	for _, p := range ps {
		if p == nil || !nameRE.MatchString(p.Name()) {
			return nil, errors.New("provider has no valid name")
		}
		if _, dup := r.byName[p.Name()]; dup {
			return nil, fmt.Errorf("provider %q registered twice", p.Name())
		}
		r.byName[p.Name()] = p
	}
	return r, nil
}

// Get returns the named provider.
func (r *Registry) Get(name string) (Provider, bool) {
	p, ok := r.byName[name]
	return p, ok
}

// Names lists the registered providers in order.
func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.byName))
	for n := range r.byName {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Len is the number of registered providers.
func (r *Registry) Len() int { return len(r.byName) }
