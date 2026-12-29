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
	_, err := c.send(ctx, http.MethodGet, userToken, path, nil, nil, maxTranscriptResponse, func(dec *json.Decoder) error {
		return decodeTranscripts(dec, &out)
	}, http.StatusOK)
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

// AgentQueue is GET /api/v1/agent/queue; an APIError with status 404 means autosre runs no investigation agent.
func (c *Client) AgentQueue(ctx context.Context, userToken string) (incidentapi.QueueResponse, error) {
	var out incidentapi.QueueResponse
	return out, c.get(ctx, userToken, incidentapi.QueuePath, nil, &out)
}

// MoveInQueue is POST /api/v1/agent/queue/moves.
func (c *Client) MoveInQueue(ctx context.Context, userToken string, req incidentapi.QueueMoveRequest) (incidentapi.QueueMoveResponse, error) {
	var out incidentapi.QueueMoveResponse
	_, err := c.do(ctx, http.MethodPost, userToken, incidentapi.QueueMovesPath, nil, req, &out, http.StatusOK)
	return out, err
}

func (c *Client) get(ctx context.Context, userToken, path string, q url.Values, out any) error {
	_, err := c.do(ctx, http.MethodGet, userToken, path, q, nil, out, http.StatusOK)
	return err
}

func (c *Client) do(ctx context.Context, method, userToken, path string, q url.Values, in, out any, ok ...int) (int, error) {
	return c.send(ctx, method, userToken, path, q, in, maxResponse, func(dec *json.Decoder) error { return dec.Decode(out) }, ok...)
}

// send decodes an accepted answer as it streams in, so no copy of the raw body is held beside what it decodes to.
func (c *Client) send(ctx context.Context, method, userToken, path string, q url.Values, in any, limit int, decode func(*json.Decoder) error, ok ...int) (int, error) {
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
	cr := &cappedReader{r: resp.Body, left: int64(limit)}
	readFailed := func() error {
		if !errors.Is(cr.err, errTooLarge) && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return ErrTimeout
		}
		return cr.err
	}
	if !slices.Contains(ok, resp.StatusCode) {
		b, _ := io.ReadAll(cr)
		if cr.err != nil {
			return 0, readFailed()
		}
		return resp.StatusCode, &APIError{Status: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After")), Message: errorMessage(b)}
	}
	dec := json.NewDecoder(cr)
	err = decode(dec)
	if err == nil {
		err = endOfAnswer(dec)
	}
	switch {
	case cr.err != nil:
		return 0, readFailed()
	case err != nil:
		return resp.StatusCode, fmt.Errorf("decode autosre api answer: %w", err)
	}
	return resp.StatusCode, nil
}

var (
	errTooLarge = errors.New("autosre api answer too large")
	errShape    = errors.New("unexpected json")
)

// cappedReader fails once the answer runs past its limit instead of handing on a truncated body, and keeps the
// first read failure so it is not mistaken for bad JSON.
type cappedReader struct {
	r    io.Reader
	left int64
	err  error
}

func (c *cappedReader) Read(p []byte) (int, error) {
	if c.err != nil {
		return 0, c.err
	}
	if c.left <= 0 {
		var one [1]byte
		n, err := c.r.Read(one[:])
		if n > 0 {
			c.err = errTooLarge
			return 0, c.err
		}
		return 0, c.keep(err)
	}
	n, err := c.r.Read(p[:min(int64(len(p)), c.left)])
	c.left -= int64(n)
	return n, c.keep(err)
}

func (c *cappedReader) keep(err error) error {
	if err != nil && err != io.EOF {
		c.err = err
	}
	return err
}

// endOfAnswer refuses anything but whitespace after the value, as json.Unmarshal would.
func endOfAnswer(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("%w: data after the answer", errShape)
		}
		return err
	}
	return nil
}

// decodeTranscripts reads the sessions one at a time, so the decoder buffers one session's JSON rather than the run's.
func decodeTranscripts(dec *json.Decoder, out *incidentapi.TranscriptsResponse) error {
	if err := expectDelim(dec, '{'); err != nil {
		return err
	}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		switch key {
		case "run_id":
			err = dec.Decode(&out.RunID)
		case "transcripts":
			err = decodeEach(dec, &out.Transcripts)
		default:
			err = dec.Decode(new(json.RawMessage))
		}
		if err != nil {
			return err
		}
	}
	return expectDelim(dec, '}')
}

func decodeEach[T any](dec *json.Decoder, out *[]T) error {
	tok, err := dec.Token()
	if err != nil || tok == nil {
		return err
	}
	if tok != json.Delim('[') {
		return fmt.Errorf("%w: %v where a list belongs", errShape, tok)
	}
	for dec.More() {
		var v T
		if err := dec.Decode(&v); err != nil {
			return err
		}
		*out = append(*out, v)
	}
	return expectDelim(dec, ']')
}

func expectDelim(dec *json.Decoder, d json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if tok != d {
		return fmt.Errorf("%w: %v where %v belongs", errShape, tok, d)
	}
	return nil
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
