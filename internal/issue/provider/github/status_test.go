package github

import (
	"context"
	"errors"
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
	if _, err := cl.IssueStatus(ctx, "o/r", "7"); err == nil {
		t.Error("missing issue read as open")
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
