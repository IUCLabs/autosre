package github

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// StagePoll marks a failed issue status read.
const StagePoll = provider.StagePoll

var _ provider.StatusReader = (*Client)(nil)

type issueState struct {
	State       string     `json:"state"`
	StateReason *string    `json:"state_reason"`
	ClosedAt    *time.Time `json:"closed_at"`
	ClosedBy    *struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"closed_by"`
}

// IssueStatus reads one issue. A 410 saying the issue was deleted is reported closed so its incident is not stuck; any
// other 410 (such as issues disabled on the repo) and a 404 are errors the poller retries.
func (c *Client) IssueStatus(ctx context.Context, repo, id string) (provider.Status, error) {
	n, err := strconv.Atoi(id)
	if err != nil || n <= 0 {
		return provider.Status{}, &APIError{Stage: StagePoll, Permanent: true, Err: errors.New("issue id must be a positive number")}
	}
	p, err := repoPath(repo)
	if err != nil {
		return provider.Status{}, &APIError{Stage: StagePoll, Permanent: true, Err: err}
	}
	tok, err := c.installationToken(ctx)
	if err != nil {
		return provider.Status{}, err
	}
	var out issueState
	if err := c.do(ctx, StagePoll, http.MethodGet, p+"/"+strconv.Itoa(n), nil, nil, tok, http.StatusOK, true, &out); err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.Status == http.StatusGone && errors.Is(err, errIssueDeleted) {
			return provider.Status{Closed: true, ClosedAt: c.now().UTC(), Reason: provider.ReasonDeleted}, nil
		}
		return provider.Status{}, err
	}
	if out.State != "closed" {
		return provider.Status{}, nil
	}
	st := provider.Status{Closed: true, ClosedAt: c.now().UTC()}
	if out.ClosedAt != nil {
		st.ClosedAt = out.ClosedAt.UTC()
	}
	if out.StateReason != nil {
		st.Reason = *out.StateReason
	}
	if out.ClosedBy != nil && strings.EqualFold(out.ClosedBy.Type, "Bot") {
		self, err := c.botLogin(ctx)
		if err != nil {
			return provider.Status{}, err
		}
		st.BySelf = strings.EqualFold(out.ClosedBy.Login, self)
	}
	return st, nil
}

// botLogin is the login GitHub shows for this App's own actions, <slug>[bot]; it is read once from GET /app.
func (c *Client) botLogin(ctx context.Context) (string, error) {
	c.botMu.Lock()
	defer c.botMu.Unlock()
	if c.bot != "" {
		return c.bot, nil
	}
	jwt, err := c.appJWT()
	if err != nil {
		return "", &APIError{Stage: StagePoll, Err: err}
	}
	var out struct {
		Slug string `json:"slug"`
	}
	if err := c.do(ctx, StagePoll, http.MethodGet, "/app", nil, nil, jwt, http.StatusOK, true, &out); err != nil {
		return "", err
	}
	if out.Slug == "" {
		return "", &APIError{Stage: StagePoll, Err: errors.New("app response has no slug")}
	}
	c.bot = out.Slug + "[bot]"
	return c.bot, nil
}
