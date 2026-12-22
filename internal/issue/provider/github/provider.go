package github

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Name is the provider name targets use, as in github:owner/repo.
const Name = "github"

const maxBody = 65536

var repoRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)

// ValidRepo reports whether s is a GitHub owner/name.
func ValidRepo(s string) bool {
	return repoRE.MatchString(s) && !strings.HasSuffix(s, ".git") && !strings.Contains(s, "..")
}

var _ provider.Provider = (*Client)(nil)

func (c *Client) Name() string { return Name }

func (c *Client) Capabilities() provider.Capabilities {
	return provider.Capabilities{Labels: true, MaxBody: maxBody}
}

func (c *Client) ValidTarget(path string) (string, error) {
	if !ValidRepo(path) {
		return "", errors.New("github target must be owner/name")
	}
	return path, nil
}

func (c *Client) Create(ctx context.Context, repo string, in provider.Issue) (string, error) {
	n, err := c.CreateIssue(ctx, repo, NewIssue{Title: in.Title, Body: in.Body, Labels: in.Labels})
	if err != nil {
		return "", err
	}
	return strconv.Itoa(n), nil
}

func (c *Client) FindByMarker(ctx context.Context, repo, ref string, since time.Time) (string, bool, error) {
	n, found, err := c.findMarker(ctx, repo, provider.Marker(ref), since)
	if err != nil || !found {
		return "", false, err
	}
	return strconv.Itoa(n), true, nil
}
