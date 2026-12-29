package wiki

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
	"strconv"
	"strings"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
	issueapi "github.com/IUCLabs/autosre/internal/issue/api"
)

// maxResponse bounds what one API answer may cost the wiki in memory.
const maxResponse = 8 << 20

// maxTranscriptResponse fits a run's every session at its cap however the API escapes it.
const maxTranscriptResponse = incident.MaxTranscripts * incidentapi.MaxTranscriptBody

// APIError is an answer from autosre other than 200.
type APIError struct {
	Status int
	// RetryAfter is the API's Retry-After in whole seconds, 0 when absent.
	RetryAfter int
	// Message is the API's own error text, already free of secrets; shown escaped.
	Message string
}

func (e *APIError) Error() string { return fmt.Sprintf("autosre api: %d %s", e.Status, e.Message) }

// ErrTimeout is an API call that ran past the wiki's timeout.
var ErrTimeout = errors.New("autosre api timed out")

// Client reads from the autosre API as the wiki's delegate, carrying the signed-in person's ID token.
type Client struct {
	base    *url.URL
	token   string
	timeout time.Duration
	http    *http.Client
}

// NewClient builds a client for the API at base; token is the delegate bearer token.
func NewClient(base string, token string, timeout time.Duration) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("api url must be an http(s) base URL")
	}
	if token == "" {
		return nil, errors.New("api token is empty")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Client{
		base:    u,
		token:   token,
		timeout: timeout,
		http: &http.Client{
			Transport: transport(),
			// A redirect would carry the user token header to wherever it points.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// transport ignores HTTP(S)_PROXY so the user token goes only to the API host.
func transport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.Proxy = nil
	return t
}

// ListIncidents is GET /api/v1/incidents with q as given.
func (c *Client) ListIncidents(ctx context.Context, userToken string, q url.Values) (incidentapi.ListResponse, error) {
	var out incidentapi.ListResponse
	return out, c.get(ctx, userToken, incidentapi.ListPath, q, &out)
}

// Incident is GET /api/v1/incidents/{ref}.
func (c *Client) Incident(ctx context.Context, userToken, ref string) (incidentapi.DetailResponse, error) {
	var out incidentapi.DetailResponse
	return out, c.get(ctx, userToken, incidentapi.ListPath+"/"+url.PathEscape(ref), nil, &out)
}

// Transcripts is GET /api/v1/incidents/{ref}/runs/{run_id}/transcript: the run's saved LLM sessions in seq order.
func (c *Client) Transcripts(ctx context.Context, userToken, ref, runID string) (incidentapi.TranscriptsResponse, error) {
	var out incidentapi.TranscriptsResponse
	path := incidentapi.ListPath + "/" + url.PathEscape(ref) + "/runs/" + url.PathEscape(runID) + "/transcript"
	_, err := c.doMax(ctx, http.MethodGet, userToken, path, nil, nil, &out, maxTranscriptResponse, http.StatusOK)
	return out, err
}

// ListIssues is GET /api/v1/issues with q as given.
func (c *Client) ListIssues(ctx context.Context, userToken string, q url.Values) (issueapi.ListResponse, error) {
	var out issueapi.ListResponse
	return out, c.get(ctx, userToken, issueapi.CreatePath, q, &out)
}

// Triage is POST /api/v1/incidents/{ref}/triage.
func (c *Client) Triage(ctx context.Context, userToken, ref string, req incidentapi.TriageRequest) (incidentapi.TriageResponse, error) {
	var out incidentapi.TriageResponse
	_, err := c.do(ctx, http.MethodPost, userToken, incidentapi.ListPath+"/"+url.PathEscape(ref)+"/triage", nil, req, &out, http.StatusOK)
	return out, err
}

// SubmitIssue is POST /api/v1/issues; created is false when the API matched an earlier request with the same key.
func (c *Client) SubmitIssue(ctx context.Context, userToken string, req issueapi.Request) (issueapi.Status, bool, error) {
	var out issueapi.Status
	code, err := c.do(ctx, http.MethodPost, userToken, issueapi.CreatePath, nil, req, &out, http.StatusAccepted, http.StatusOK)
	return out, code == http.StatusAccepted, err
}

func (c *Client) get(ctx context.Context, userToken, path string, q url.Values, out any) error {
	_, err := c.do(ctx, http.MethodGet, userToken, path, q, nil, out, http.StatusOK)
	return err
}

func (c *Client) do(ctx context.Context, method, userToken, path string, q url.Values, in, out any, ok ...int) (int, error) {
	return c.doMax(ctx, method, userToken, path, q, in, out, maxResponse, ok...)
}

func (c *Client) doMax(ctx context.Context, method, userToken, path string, q url.Values, in, out any, limit int, ok ...int) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	u := *c.base
	u.Path += path
	u.RawPath = ""
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set(auth.UserTokenHeader, userToken)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 0, ErrTimeout
		}
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 0, ErrTimeout
		}
		return 0, err
	}
	if len(b) > limit {
		return 0, errors.New("autosre api answer too large")
	}
	if !slices.Contains(ok, resp.StatusCode) {
		return resp.StatusCode, &APIError{Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After")), Message: errorMessage(b)}
	}
	if err := json.Unmarshal(b, out); err != nil {
		return resp.StatusCode, fmt.Errorf("decode autosre api answer: %w", err)
	}
	return resp.StatusCode, nil
}

// retryAfter reads delta-seconds only; an HTTP date or junk counts as absent.
func retryAfter(v string) int {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// errorMessage reads both API error shapes: the incident API's field and the issue API's fields list.
func errorMessage(body []byte) string {
	var e struct {
		Error  string `json:"error"`
		Field  string `json:"field"`
		Fields []struct {
			Field   string `json:"field"`
			Message string `json:"message"`
		} `json:"fields"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	var parts []string
	if e.Field != "" {
		parts = append(parts, e.Field+": "+e.Error)
	}
	for _, f := range e.Fields {
		parts = append(parts, f.Field+": "+f.Message)
	}
	if len(parts) == 0 {
		return e.Error
	}
	msg := []rune(strings.Join(parts, "; "))
	return string(msg[:min(len(msg), 500)])
}
