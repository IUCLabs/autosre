// Package github is the GitHub App issue provider.
package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

const (
	// apiVersion is the REST version GitHub's docs pin in every example.
	apiVersion = "2026-03-10"
	// jwtLifetime stays under GitHub's 10 minute cap with room for clock drift.
	jwtLifetime = 9 * time.Minute
	// jwtBackdate is GitHub's recommended iat skew allowance.
	jwtBackdate = 60 * time.Second
	// tokenRefreshBefore renews installation tokens well before their one hour expiry.
	tokenRefreshBefore = 5 * time.Minute
	maxResponseBytes   = 16 << 20
	// maxSearchPages fails a marker search closed rather than paging an unbounded repo.
	maxSearchPages = 10
	searchPageSize = 100
	// maxInlineWait bounds how long one call sleeps for a rate limit before handing the wait to the row's backoff.
	maxInlineWait = 30 * time.Second
	// rateLimitDefaultWait is GitHub's advice when a secondary limit gives no retry hint.
	rateLimitDefaultWait = time.Minute
	// createGap is GitHub's advised minimum spacing between mutating requests.
	createGap = time.Second
)

// APIError is a failed GitHub call.
type APIError = provider.Error

const (
	StageToken  = provider.StageToken
	StageSearch = provider.StageSearch
	StageCreate = provider.StageCreate
)

// ParsePrivateKey reads a GitHub App PEM key (PKCS#1 as GitHub issues it, or PKCS#8); errors never quote the input.
func ParsePrivateKey(pemBytes []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("github app private key is not PEM")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("github app private key is neither PKCS#1 nor PKCS#8")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("github app private key is not RSA")
	}
	return rk, nil
}

// ClientOptions configures a Client.
type ClientOptions struct {
	BaseURL        string
	AppID          string
	InstallationID int64
	Key            *rsa.PrivateKey
	Timeout        time.Duration
	MaxRetries     int
	HTTP           *http.Client
	Now            func() time.Time
	Sleep          func(context.Context, time.Duration) error
}

// Client calls the GitHub REST API as one App installation.
type Client struct {
	base       *url.URL
	appID      string
	install    int64
	key        *rsa.PrivateKey
	http       *http.Client
	maxRetries int
	now        func() time.Time
	sleep      func(context.Context, time.Duration) error

	mu       sync.Mutex
	token    string
	tokenExp time.Time

	// botMu guards bot only; it is never held across a request.
	botMu sync.Mutex
	bot   string

	gate         sync.Mutex
	blockedUntil time.Time
	nextCreate   time.Time
}

// NewClient builds a Client; it makes no request until used.
func NewClient(o ClientOptions) (*Client, error) {
	u, err := url.Parse(o.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("github api url must be an http(s) URL")
	}
	if o.AppID == "" || o.InstallationID <= 0 || o.Key == nil {
		return nil, errors.New("github client needs an app id, installation id and private key")
	}
	if o.Timeout <= 0 {
		return nil, errors.New("github client timeout must be positive")
	}
	c := &Client{base: u, appID: o.AppID, install: o.InstallationID, key: o.Key, http: o.HTTP, maxRetries: o.MaxRetries, now: o.Now, sleep: o.Sleep}
	if c.http == nil {
		c.http = &http.Client{}
	}
	cp := *c.http
	cp.Timeout = o.Timeout
	c.http = &cp
	if c.maxRetries <= 0 {
		c.maxRetries = 3
	}
	if c.now == nil {
		c.now = time.Now
	}
	if c.sleep == nil {
		c.sleep = sleepCtx
	}
	return c, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// appJWT signs the RS256 App JWT GitHub requires for the installation token endpoint.
func (c *Client) appJWT() (string, error) {
	now := c.now()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT"})
	claims, err := json.Marshal(map[string]any{
		"iat": now.Add(-jwtBackdate).Unix(),
		"exp": now.Add(jwtLifetime).Unix(),
		"iss": c.appID,
	})
	if err != nil {
		return "", err
	}
	signing := b64(header) + "." + b64(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(nil, c.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

// installationToken returns a cached token, minting one narrowed to issues:write when it is near expiry.
func (c *Client) installationToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && c.now().Before(c.tokenExp.Add(-tokenRefreshBefore)) {
		return c.token, nil
	}
	jwt, err := c.appJWT()
	if err != nil {
		return "", &APIError{Stage: StageToken, Err: err}
	}
	var out struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	body := map[string]any{"permissions": map[string]string{"issues": "write"}}
	path := "/app/installations/" + strconv.FormatInt(c.install, 10) + "/access_tokens"
	if err := c.do(ctx, StageToken, http.MethodPost, path, nil, body, jwt, http.StatusCreated, true, &out); err != nil {
		return "", err
	}
	if out.Token == "" || out.ExpiresAt.IsZero() {
		return "", &APIError{Stage: StageToken, Err: errors.New("token response missing token or expires_at")}
	}
	c.token, c.tokenExp = out.Token, out.ExpiresAt
	return c.token, nil
}

// NewIssue is the request body of POST /repos/{owner}/{repo}/issues.
type NewIssue struct {
	Title  string   `json:"title"`
	Body   string   `json:"body"`
	Labels []string `json:"labels,omitempty"`
}

func repoPath(repo string) (string, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || !ValidRepo(repo) {
		return "", errors.New("repo must be owner/name")
	}
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/issues", nil
}

// CreateIssue opens an issue and returns its number; a 5xx or transport error may hide a created issue, so it is never retried here.
func (c *Client) CreateIssue(ctx context.Context, repo string, in NewIssue) (int, error) {
	p, err := repoPath(repo)
	if err != nil {
		return 0, &APIError{Stage: StageCreate, Permanent: true, Err: err}
	}
	tok, err := c.installationToken(ctx)
	if err != nil {
		return 0, err
	}
	if err := c.blocked(StageCreate); err != nil {
		return 0, err
	}
	if err := c.paceCreate(ctx); err != nil {
		return 0, err
	}
	var out struct {
		Number int `json:"number"`
	}
	if err := c.do(ctx, StageCreate, http.MethodPost, p, nil, in, tok, http.StatusCreated, false, &out); err != nil {
		return 0, err
	}
	if out.Number <= 0 {
		return 0, &APIError{Stage: StageCreate, Err: errors.New("create response has no issue number")}
	}
	return out.Number, nil
}

// findMarker looks for an issue created since 'since' whose body holds marker.
// It lists the repo's issues newest-first rather than using the search API, whose index lags new issues.
func (c *Client) findMarker(ctx context.Context, repo, marker string, since time.Time) (int, bool, error) {
	p, err := repoPath(repo)
	if err != nil {
		return 0, false, &APIError{Stage: StageSearch, Permanent: true, Err: err}
	}
	tok, err := c.installationToken(ctx)
	if err != nil {
		return 0, false, err
	}
	for page := 1; page <= maxSearchPages; page++ {
		q := url.Values{}
		q.Set("state", "all")
		q.Set("since", since.UTC().Format(time.RFC3339))
		q.Set("sort", "created")
		q.Set("direction", "desc")
		q.Set("per_page", strconv.Itoa(searchPageSize))
		q.Set("page", strconv.Itoa(page))
		var items []struct {
			Number      int             `json:"number"`
			Body        string          `json:"body"`
			CreatedAt   time.Time       `json:"created_at"`
			PullRequest json.RawMessage `json:"pull_request"`
		}
		if err := c.do(ctx, StageSearch, http.MethodGet, p, q, nil, tok, http.StatusOK, true, &items); err != nil {
			return 0, false, err
		}
		for _, it := range items {
			if it.CreatedAt.Before(since) {
				return 0, false, nil
			}
			if isAbsent(it.PullRequest) && strings.Contains(it.Body, marker) {
				return it.Number, true, nil
			}
		}
		if len(items) < searchPageSize {
			return 0, false, nil
		}
	}
	return 0, false, &APIError{Stage: StageSearch, Err: errors.New("marker search exceeded page limit")}
}

func isAbsent(raw json.RawMessage) bool {
	return len(raw) == 0 || bytes.Equal(raw, []byte("null"))
}

var errRateLimited = errors.New("rate limited; request not sent")

// blocked refuses to send while a rate limit GitHub reported to any caller is still running.
func (c *Client) blocked(stage string) error {
	if wait := c.BlockedFor(); wait > 0 {
		return &APIError{Stage: stage, RetryAfter: wait, Err: errRateLimited}
	}
	return nil
}

// BlockedFor is how long the client will keep refusing to send after a rate limit.
func (c *Client) BlockedFor() time.Duration {
	c.gate.Lock()
	defer c.gate.Unlock()
	return max(c.blockedUntil.Sub(c.now()), 0)
}

func (c *Client) block(wait time.Duration) {
	c.gate.Lock()
	defer c.gate.Unlock()
	if until := c.now().Add(wait); until.After(c.blockedUntil) {
		c.blockedUntil = until
	}
}

// paceCreate reserves the next create slot before sleeping, so concurrent callers queue without holding the lock.
func (c *Client) paceCreate(ctx context.Context) error {
	c.gate.Lock()
	now := c.now()
	slot := now
	if c.nextCreate.After(now) {
		slot = c.nextCreate
	}
	c.nextCreate = slot.Add(createGap)
	c.gate.Unlock()
	if wait := slot.Sub(now); wait > 0 {
		if err := c.sleep(ctx, wait); err != nil {
			return &APIError{Stage: StageCreate, Err: err}
		}
	}
	return nil
}

// do sends one request with retries: rate limits are always retried (GitHub rejected the request), 5xx and transport errors only when retrySafe.
func (c *Client) do(ctx context.Context, stage, method, path string, q url.Values, in any, bearer string, want int, retrySafe bool, out any) error {
	var payload []byte
	if in != nil {
		var err error
		if payload, err = json.Marshal(in); err != nil {
			return &APIError{Stage: stage, Err: err}
		}
	}
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + path
	u.RawQuery = q.Encode()
	if err := c.blocked(stage); err != nil {
		return err
	}
	backoff := time.Second
	for attempt := 0; ; attempt++ {
		status, wait, err := c.once(ctx, method, u.String(), payload, bearer, want, out)
		if err == nil {
			return nil
		}
		if status == http.StatusUnauthorized && stage != StageToken {
			c.dropToken(bearer)
		}
		last := attempt >= c.maxRetries || ctx.Err() != nil
		switch {
		case status == want:
			return &APIError{Stage: stage, Status: status, Err: err}
		case wait > 0:
			c.block(wait)
			if last || wait > maxInlineWait {
				return &APIError{Stage: stage, Status: status, RetryAfter: wait}
			}
		case status >= 500 || status == 0:
			if !retrySafe || last {
				return &APIError{Stage: stage, Status: status, Err: transportErr(status, err)}
			}
			wait = backoff
			backoff *= 2
		default:
			// Only a malformed create is answered the same way every time; token and search 4xx, and a throttle or spam 422, may clear.
			permanent := stage == StageCreate && (status == http.StatusBadRequest || errors.Is(err, errValidation))
			return &APIError{Stage: stage, Status: status, Permanent: permanent, Err: transportErr(status, err)}
		}
		if err := c.sleep(ctx, wait); err != nil {
			return &APIError{Stage: stage, Status: status, Err: err}
		}
	}
}

func transportErr(status int, err error) error {
	if errors.Is(err, errStatus) && !errors.Is(err, errIssueDeleted) {
		return nil
	}
	return err
}

// dropToken forgets the cached installation token when GitHub rejected it, so the next call mints a fresh one; a
// rejected App JWT, or a token already replaced, leaves the cache alone.
func (c *Client) dropToken(rejected string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token == rejected {
		c.token = ""
	}
}

var (
	errStatus     = errors.New("unexpected status")
	errValidation = fmt.Errorf("%w: validation failed", errStatus)
	// errIssueDeleted is a 410 whose message says the issue was deleted; GitHub also answers 410 when a repo has issues disabled.
	errIssueDeleted = fmt.Errorf("%w: issue was deleted", errStatus)
)

func issueDeleted(body []byte) bool {
	var v struct {
		Message string `json:"message"`
	}
	return json.Unmarshal(body, &v) == nil && strings.Contains(strings.ToLower(v.Message), "issue was deleted")
}

var fieldCodes = map[string]bool{"missing": true, "missing_field": true, "invalid": true, "already_exists": true, "unprocessable": true}

// validationFailed reports whether a 422 body holds only field validation errors, including a custom "is too long", which fail the same way on retry; throttles and spam refusals do not.
func validationFailed(body []byte) bool {
	var v struct {
		Message string `json:"message"`
		Errors  []struct {
			Field   string `json:"field"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(body, &v) != nil || !strings.EqualFold(v.Message, "Validation Failed") || len(v.Errors) == 0 {
		return false
	}
	for _, e := range v.Errors {
		msg := strings.ToLower(e.Message)
		if e.Field == "" || strings.Contains(msg, "too quickly") || strings.Contains(msg, "spam") {
			return false
		}
		if !fieldCodes[e.Code] && (e.Code != "custom" || !strings.Contains(msg, "is too long")) {
			return false
		}
	}
	return true
}

// once returns the status (0 on transport failure) and, for a rate limit, how long GitHub asks us to wait.
func (c *Client) once(ctx context.Context, method, target string, payload []byte, bearer string, want int, out any) (int, time.Duration, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("Authorization", "Bearer "+bearer)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != want {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusUnprocessableEntity && validationFailed(snippet) {
			return resp.StatusCode, 0, errValidation
		}
		if resp.StatusCode == http.StatusGone && issueDeleted(snippet) {
			return resp.StatusCode, 0, errIssueDeleted
		}
		return resp.StatusCode, c.rateLimitWait(resp, snippet), errStatus
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return 0, 0, err
	}
	if len(b) > maxResponseBytes {
		return resp.StatusCode, 0, errors.New("response exceeds size limit")
	}
	if err := json.Unmarshal(b, out); err != nil {
		return resp.StatusCode, 0, fmt.Errorf("decode response: %w", err)
	}
	return resp.StatusCode, 0, nil
}

// rateLimitWait follows GitHub's rate-limit guidance: Retry-After, else the primary reset when remaining is 0, else a minute for a 429.
func (c *Client) rateLimitWait(resp *http.Response, body []byte) time.Duration {
	if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode != http.StatusForbidden {
		return 0
	}
	if v := resp.Header.Get("Retry-After"); v != "" {
		if s, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && s >= 0 {
			return max(time.Duration(s)*time.Second, time.Second)
		}
		if t, err := http.ParseTime(v); err == nil {
			return max(t.Sub(c.now()), time.Second)
		}
	}
	if resp.Header.Get("X-Ratelimit-Remaining") == "0" {
		if s, err := strconv.ParseInt(resp.Header.Get("X-Ratelimit-Reset"), 10, 64); err == nil {
			return max(time.Unix(s, 0).Sub(c.now()), time.Second)
		}
	}
	// A 403 that is not a secondary rate limit is a permission problem; retrying will not help.
	if resp.StatusCode == http.StatusTooManyRequests || bytes.Contains(bytes.ToLower(body), []byte("rate limit")) {
		return rateLimitDefaultWait
	}
	return 0
}
