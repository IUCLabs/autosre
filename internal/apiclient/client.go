// Package apiclient calls the autosre incident API as a static service actor, such as the llm actor an investigation Job holds.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
)

// maxResponse bounds what one API answer may cost the caller in memory.
const maxResponse = 8 << 20

// DefaultAttempts is how often a call is tried when the API is unreachable or busy.
const DefaultAttempts = 3

// APIError is an answer from autosre outside the call's expected statuses.
type APIError struct {
	Status int
	// Field is the request field the API blamed, when it named one.
	Field   string
	Message string
}

func (e *APIError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("autosre api: %d %s: %s", e.Status, e.Field, e.Message)
	}
	return fmt.Sprintf("autosre api: %d %s", e.Status, e.Message)
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var ae *APIError
	return errors.As(err, &ae) && ae.Status == status
}

// Client calls the incident API with one bearer token.
type Client struct {
	base     *url.URL
	token    string
	timeout  time.Duration
	http     *http.Client
	attempts int
	backoff  time.Duration
}

// New builds a client for the API at base; timeout bounds each attempt.
func New(base, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(base), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("api url must be an http(s) base URL with no credentials, query or fragment")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("api token is empty")
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	// The token goes only to the API host, never through a proxy from the environment.
	t.Proxy = nil
	return &Client{
		base:    u,
		token:   token,
		timeout: timeout,
		http: &http.Client{
			Transport: t,
			// A redirect would carry the bearer token to wherever it points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		attempts: DefaultAttempts,
		backoff:  time.Second,
	}, nil
}

// Incident is GET /api/v1/incidents/{ref}.
func (c *Client) Incident(ctx context.Context, ref string) (incidentapi.DetailResponse, error) {
	var out incidentapi.DetailResponse
	_, err := c.do(ctx, http.MethodGet, incidentPath(ref, ""), nil, &out, http.StatusOK)
	return out, err
}

// RecordRun is POST /api/v1/incidents/{ref}/runs.
func (c *Client) RecordRun(ctx context.Context, ref string, req incidentapi.RunRequest) (incidentapi.RunResponse, error) {
	var out incidentapi.RunResponse
	_, err := c.do(ctx, http.MethodPost, incidentPath(ref, "/runs"), req, &out, http.StatusOK)
	return out, err
}

// AddFinding is POST /api/v1/incidents/{ref}/findings; created is false when the API matched an identical earlier finding.
func (c *Client) AddFinding(ctx context.Context, ref string, req incidentapi.FindingRequest) (incidentapi.FindingResponse, bool, error) {
	var out incidentapi.FindingResponse
	code, err := c.do(ctx, http.MethodPost, incidentPath(ref, "/findings"), req, &out, http.StatusCreated, http.StatusOK)
	return out, code == http.StatusCreated, err
}

// AddRecommendation is POST /api/v1/incidents/{ref}/recommendations.
func (c *Client) AddRecommendation(ctx context.Context, ref string, req incidentapi.RecommendationRequest) (incidentapi.RecommendationResponse, error) {
	var out incidentapi.RecommendationResponse
	_, err := c.do(ctx, http.MethodPost, incidentPath(ref, "/recommendations"), req, &out, http.StatusCreated)
	return out, err
}

func incidentPath(ref, suffix string) string {
	return incidentapi.ListPath + "/" + url.PathEscape(ref) + suffix
}

// do retries a call that never reached the API or found it busy; every write it makes is safe to repeat.
func (c *Client) do(ctx context.Context, method, path string, in, out any, ok ...int) (int, error) {
	var body []byte
	if in != nil {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(in); err != nil {
			return 0, err
		}
		body = bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	}
	var lastErr error
	for attempt := range c.attempts {
		if attempt > 0 {
			t := time.NewTimer(c.backoff << (attempt - 1))
			select {
			case <-ctx.Done():
				t.Stop()
				return 0, errors.Join(ctx.Err(), lastErr)
			case <-t.C:
			}
		}
		code, retry, err := c.once(ctx, method, path, body, out, ok)
		if err == nil || !retry || ctx.Err() != nil {
			return code, err
		}
		lastErr = err
	}
	return 0, lastErr
}

func (c *Client) once(ctx context.Context, method, path string, body []byte, out any, ok []int) (int, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	u := *c.base
	u.Path += path
	u.RawPath = ""
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), r)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, true, fmt.Errorf("autosre api %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return 0, true, fmt.Errorf("autosre api %s %s: read: %w", method, path, err)
	}
	if len(b) > maxResponse {
		return 0, false, errors.New("autosre api answer too large")
	}
	if !slices.Contains(ok, resp.StatusCode) {
		ae := apiError(resp.StatusCode, b)
		switch resp.StatusCode {
		case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			return resp.StatusCode, true, ae
		}
		return resp.StatusCode, false, ae
	}
	if err := json.Unmarshal(b, out); err != nil {
		return resp.StatusCode, false, fmt.Errorf("decode autosre api answer: %w", err)
	}
	return resp.StatusCode, false, nil
}

func apiError(status int, body []byte) *APIError {
	var e struct {
		Error string `json:"error"`
		Field string `json:"field"`
	}
	_ = json.Unmarshal(body, &e)
	msg := []rune(e.Error)
	if len(msg) == 0 {
		msg = []rune(http.StatusText(status))
	}
	return &APIError{Status: status, Field: e.Field, Message: string(msg[:min(len(msg), 500)])}
}
