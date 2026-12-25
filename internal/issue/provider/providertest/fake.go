// Package providertest is an in-memory issue provider for tests.
package providertest

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Issue is one stored issue.
type Issue struct {
	provider.Issue
	ID        string
	CreatedAt time.Time
}

// Result overrides one call; Created means the create still happened, as when a provider fails after writing.
type Result struct {
	Err     error
	Created bool
}

// Fake is a provider whose issues live in memory; paths must contain a slash.
type Fake struct {
	ProviderName string
	Caps         provider.Capabilities
	Now          func() time.Time

	mu           sync.Mutex
	issues       map[string][]Issue
	creates      int
	searches     int
	polls        int
	statuses     map[string]provider.Status
	blockedUntil time.Time
	createHook   func(n int) *Result
	searchHook   func(n int) *Result
	pollHook     func(n int) *Result
}

// New builds a Fake named name.
func New(name string, now func() time.Time) *Fake {
	return &Fake{ProviderName: name, Now: now, issues: map[string][]Issue{}, statuses: map[string]provider.Status{}}
}

func (f *Fake) Name() string { return f.ProviderName }

func (f *Fake) Capabilities() provider.Capabilities { return f.Caps }

func (f *Fake) ValidTarget(path string) (string, error) {
	if !strings.Contains(path, "/") {
		return "", errors.New("fake target needs a slash")
	}
	return path, nil
}

// OnCreate sets a hook called with the 1-based create count.
func (f *Fake) OnCreate(h func(n int) *Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createHook = h
}

// OnSearch sets a hook called with the 1-based search count.
func (f *Fake) OnSearch(h func(n int) *Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.searchHook = h
}

// OnPoll sets a hook called with the 1-based status read count.
func (f *Fake) OnPoll(h func(n int) *Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pollHook = h
}

// SetStatus sets what IssueStatus reports for the issue at path with id; issues default to open.
func (f *Fake) SetStatus(path, id string, st provider.Status) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statuses[path+"#"+id] = st
}

// IssueStatus makes the Fake a provider.StatusReader.
func (f *Fake) IssueStatus(_ context.Context, path, id string) (provider.Status, error) {
	if err := f.blocked(provider.StagePoll); err != nil {
		return provider.Status{}, err
	}
	f.mu.Lock()
	f.polls++
	n, hook := f.polls, f.pollHook
	f.mu.Unlock()
	if hook != nil {
		if res := hook(n); res != nil {
			f.rateLimited(res.Err)
			return provider.Status{}, res.Err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statuses[path+"#"+id], nil
}

// Polls counts status reads, including failed ones.
func (f *Fake) Polls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.polls
}

// Block makes the provider refuse calls for d, as after a rate limit.
func (f *Fake) Block(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.blockedUntil = f.Now().Add(d)
}

func (f *Fake) BlockedFor() time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return max(f.blockedUntil.Sub(f.Now()), 0)
}

func (f *Fake) blocked(stage string) error {
	if wait := f.BlockedFor(); wait > 0 {
		return &provider.Error{Stage: stage, RetryAfter: wait, Err: errors.New("blocked")}
	}
	return nil
}

// rateLimited blocks the provider when a hook returns a rate-limit error, as a real client does.
func (f *Fake) rateLimited(err error) {
	var pe *provider.Error
	if errors.As(err, &pe) && pe.RetryAfter > 0 {
		f.Block(pe.RetryAfter)
	}
}

func (f *Fake) Create(_ context.Context, path string, in provider.Issue) (string, error) {
	if err := f.blocked(provider.StageCreate); err != nil {
		return "", err
	}
	f.mu.Lock()
	f.creates++
	n, hook := f.creates, f.createHook
	f.mu.Unlock()
	var res *Result
	if hook != nil {
		res = hook(n)
	}
	if res != nil && !res.Created {
		f.rateLimited(res.Err)
		return "", res.Err
	}
	f.mu.Lock()
	id := strconv.Itoa(len(f.issues[path]) + 1)
	in.Labels = append([]string(nil), in.Labels...)
	f.issues[path] = append(f.issues[path], Issue{Issue: in, ID: id, CreatedAt: f.Now()})
	f.mu.Unlock()
	if res != nil {
		f.rateLimited(res.Err)
		return "", res.Err
	}
	return id, nil
}

func (f *Fake) FindByMarker(_ context.Context, path, ref string, since time.Time) (string, bool, error) {
	if err := f.blocked(provider.StageSearch); err != nil {
		return "", false, err
	}
	f.mu.Lock()
	f.searches++
	n, hook := f.searches, f.searchHook
	f.mu.Unlock()
	if hook != nil {
		if res := hook(n); res != nil {
			f.rateLimited(res.Err)
			return "", false, res.Err
		}
	}
	for _, is := range f.All(path) {
		if !is.CreatedAt.Before(since) && strings.Contains(is.Body, provider.Marker(ref)) {
			return is.ID, true, nil
		}
	}
	return "", false, nil
}

// All returns the issues at path.
func (f *Fake) All(path string) []Issue {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Issue(nil), f.issues[path]...)
}

// Total counts issues at every path.
func (f *Fake) Total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, is := range f.issues {
		n += len(is)
	}
	return n
}

// Creates counts create calls, including failed ones.
func (f *Fake) Creates() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates
}

// Searches counts marker searches.
func (f *Fake) Searches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.searches
}
