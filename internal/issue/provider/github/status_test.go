package github

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

func (f *fakeGitHub) add(repo string, is fakeIssue) {
	f.mu.Lock()
	defer f.mu.Unlock()
	is.Number = len(f.issues[repo]) + 1
	f.issues[repo] = append(f.issues[repo], &is)
}

func TestIssueStatus(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	gh.slug = "autosre-app"
	closedAt := c.Now().Add(-time.Hour).Truncate(time.Second)
	gh.add("o/r", fakeIssue{Title: "open"})
	gh.add("o/r", fakeIssue{Title: "by person", ClosedBy: "sam", ClosedByType: "User", StateReason: "completed", ClosedAt: closedAt})
	gh.add("o/r", fakeIssue{Title: "by us", ClosedBy: "autosre-app[bot]", ClosedByType: "Bot", StateReason: "not_planned", ClosedAt: closedAt})
	gh.add("o/r", fakeIssue{Title: "by another bot", ClosedBy: "renovate[bot]", ClosedByType: "Bot", StateReason: "completed", ClosedAt: closedAt})
	gh.add("o/r", fakeIssue{Title: "deleted", Gone: true})
	cl := gh.client(t, nil)
	ctx := context.Background()

	want := []provider.Status{
		{},
		{Closed: true, ClosedAt: closedAt, Reason: "completed"},
		{Closed: true, ClosedAt: closedAt, Reason: "not_planned", BySelf: true},
		{Closed: true, ClosedAt: closedAt, Reason: "completed"},
		{Closed: true, ClosedAt: c.Now().UTC(), Reason: provider.ReasonDeleted},
	}
	for i, w := range want {
		got, err := cl.IssueStatus(ctx, "o/r", strconv.Itoa(i+1))
		if err != nil {
			t.Fatalf("issue %d: %v", i+1, err)
		}
		if got != w {
			t.Errorf("issue %d: %+v, want %+v", i+1, got, w)
		}
	}
	if n := gh.count(&gh.appCalls); n != 1 {
		t.Fatalf("GET /app called %d times, want once and cached", n)
	}
	if perms := gh.perms(); len(perms) != 1 || perms[0]["issues"] != "write" {
		t.Fatalf("token permissions = %v", perms)
	}
}

func TestIssueStatusErrors(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	cl := gh.client(t, nil)
	ctx := context.Background()
	for _, id := range []string{"", "0", "-1", "x"} {
		_, err := cl.IssueStatus(ctx, "o/r", id)
		var apiErr *APIError
		if !errors.As(err, &apiErr) || !apiErr.Permanent || apiErr.Stage != StagePoll {
			t.Errorf("id %q: err = %v, want permanent poll error", id, err)
		}
	}
	if _, err := cl.IssueStatus(ctx, "../r", "1"); err == nil {
		t.Error("bad repo accepted")
	}
	_, err := cl.IssueStatus(ctx, "o/r", "7")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound || apiErr.Permanent || apiErr.Stage != StagePoll || apiErr.RetryAfter != 0 {
		t.Errorf("missing issue: err = %v, want a retried 404 poll error", err)
	}
	if gh.count(&gh.gets) != 1 {
		t.Fatalf("malformed requests reached GitHub: %d gets", gh.count(&gh.gets))
	}
}

func TestIssueStatusRateLimitBlocks(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	gh.add("o/r", fakeIssue{Title: "t"})
	gh.getHook = func(int) *fakeResponse {
		return &fakeResponse{status: 403, header: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": strconv.FormatInt(c.Now().Add(10*time.Minute).Unix(), 10)}}
	}
	cl := gh.client(t, nil)
	_, err := cl.IssueStatus(context.Background(), "o/r", "1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Stage != StagePoll || apiErr.RetryAfter <= 0 {
		t.Fatalf("err = %v, want a poll rate limit", err)
	}
	if cl.BlockedFor() <= 0 {
		t.Fatal("rate limit did not block the client")
	}
	if _, err := cl.IssueStatus(context.Background(), "o/r", "1"); err == nil || gh.count(&gh.gets) != 1 {
		t.Fatalf("read sent while blocked: gets=%d err=%v", gh.count(&gh.gets), err)
	}
	var _ provider.StatusReader = cl
}

// Only a 410 whose message says the issue was deleted closes it; issues disabled on the repo also answer 410 and must not.
func TestIssueStatusGoneOnlyWhenDeleted(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	gh.add("o/r", fakeIssue{Title: "disabled", Gone: true, GoneMessage: "Issues are disabled for this repo"})
	gh.add("o/r", fakeIssue{Title: "deleted", Gone: true})
	cl := gh.client(t, nil)
	ctx := context.Background()

	got, err := cl.IssueStatus(ctx, "o/r", "1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusGone || apiErr.Permanent || apiErr.Stage != StagePoll || got.Closed {
		t.Fatalf("issues disabled: status %+v err %v, want a retried 410 poll error", got, err)
	}
	got, err = cl.IssueStatus(ctx, "o/r", "2")
	if err != nil || !got.Closed || got.Reason != provider.ReasonDeleted {
		t.Fatalf("deleted issue: %+v %v", got, err)
	}
}

// A 401 from GET /app rejects the App JWT, not the installation token: the cached token is kept, and the slug read
// holds no lock across the request.
func TestIssueStatusAppUnauthorizedKeepsToken(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	gh.add("o/r", fakeIssue{Title: "by a bot", ClosedBy: "renovate[bot]", ClosedByType: "Bot", StateReason: "completed", ClosedAt: c.Now()})
	cl := gh.client(t, nil)
	lockFree := make(chan bool, 8)
	gh.appHook = func(int) *fakeResponse {
		ok := cl.botMu.TryLock()
		if ok {
			cl.botMu.Unlock()
		}
		lockFree <- ok
		return &fakeResponse{status: http.StatusUnauthorized, body: `{"message":"Bad credentials"}`}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := cl.IssueStatus(ctx, "o/r", "1")
		done <- err
	}()
	select {
	case err := <-done:
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Stage != StagePoll {
			t.Fatalf("err = %v, want a 401 poll error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("IssueStatus deadlocked after GET /app answered 401")
	}
	if !<-lockFree {
		t.Fatal("botMu held across GET /app")
	}
	if _, err := cl.installationToken(ctx); err != nil {
		t.Fatalf("token lock left held: %v", err)
	}
	if n := gh.count(&gh.tokenCalls); n != 1 {
		t.Fatalf("token minted %d times, want the cached one kept after an App JWT 401", n)
	}
}

// A 401 on an installation-token request drops that token so the next call mints a fresh one.
func TestIssueStatusTokenUnauthorizedDropsToken(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	gh.add("o/r", fakeIssue{Title: "t"})
	gh.getHook = func(n int) *fakeResponse {
		if n == 1 {
			return &fakeResponse{status: http.StatusUnauthorized, body: `{"message":"Bad credentials"}`}
		}
		return nil
	}
	cl := gh.client(t, nil)
	ctx := context.Background()
	if _, err := cl.IssueStatus(ctx, "o/r", "1"); err == nil {
		t.Fatal("401 read succeeded")
	}
	if _, err := cl.IssueStatus(ctx, "o/r", "1"); err != nil {
		t.Fatal(err)
	}
	if n := gh.count(&gh.tokenCalls); n != 2 {
		t.Fatalf("token minted %d times, want a fresh one after the 401", n)
	}
}

// A 200 with a state other than open or closed is a retried error, never read as open.
func TestIssueStatusUnknownState(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	gh.add("o/r", fakeIssue{Title: "t"})
	gh.getHook = func(int) *fakeResponse {
		return &fakeResponse{status: http.StatusOK, body: `{"number":1,"state":"locked"}`}
	}
	cl := gh.client(t, nil)
	got, err := cl.IssueStatus(context.Background(), "o/r", "1")
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Permanent || apiErr.Stage != StagePoll || apiErr.RetryAfter != 0 || got != (provider.Status{}) {
		t.Fatalf("status %+v err %v, want a retried poll error", got, err)
	}
}
