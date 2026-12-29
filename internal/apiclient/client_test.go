package apiclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	incidentapi "github.com/IUCLabs/autosre/internal/incident/api"
)

const testToken = "0123456789abcdef-llm"

func newServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: ln, Config: &http.Server{Handler: h}}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func newClient(t *testing.T, url string) *Client {
	t.Helper()
	c, err := New(url+"/", testToken, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.backoff = time.Millisecond
	return c
}

func TestNewRejectsBadInput(t *testing.T) {
	for _, u := range []string{"", "ftp://x", "https://", "https://u:p@x", "https://x/?a=1", "https://x/#f", "x"} {
		if _, err := New(u, testToken, 0); err == nil {
			t.Errorf("url %q accepted", u)
		}
	}
	if _, err := New("https://autosre.example", "  ", 0); err == nil {
		t.Error("blank token accepted")
	}
}

func TestClientIgnoresProxyAndRedirects(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	var hits atomic.Int32
	other := newServer(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) })
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	})
	_, err := newClient(t, srv.URL).Incident(context.Background(), "inc-0000000000000001")
	if !IsStatus(err, http.StatusFound) || hits.Load() != 0 {
		t.Fatalf("err = %v, redirect target hit %d times", err, hits.Load())
	}
}

func TestIncidentSendsTokenAndDecodes(t *testing.T) {
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/base/api/v1/incidents/inc-0000000000000001" || r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("request %s %s auth %q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `{"incident":{"ref":"inc-0000000000000001","labels":{"alertname":"X"}},"runs":[{"run_id":"inv-1","status":"queued"}]}`)
	})
	d, err := newClient(t, srv.URL+"/base").Incident(context.Background(), "inc-0000000000000001")
	if err != nil || d.Incident.Labels["alertname"] != "X" || d.Runs[0].Status != "queued" {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestWritesPostJSONAndReportCreated(t *testing.T) {
	var gotPaths []string
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		gotPaths = append(gotPaths, r.URL.Path)
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("%s with %q", r.Method, r.Header.Get("Content-Type"))
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body["run_id"] != "inv-1" {
			t.Errorf("body %v %v", body, err)
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/runs"):
			_, _ = io.WriteString(w, `{"run":{"run_id":"inv-1","status":"running"},"changed":true}`)
		case strings.HasSuffix(r.URL.Path, "/findings") && body["text"] == "again":
			_, _ = io.WriteString(w, `{"finding":{"kind":"cause","text":"again"}}`)
		case strings.HasSuffix(r.URL.Path, "/findings"):
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"finding":{"kind":"cause","text":"new"}}`)
		case strings.HasSuffix(r.URL.Path, "/recommendations"):
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"recommendation":{"state":"will_fix"}}`)
		}
	})
	c := newClient(t, srv.URL)
	ctx := context.Background()
	const ref = "inc-0000000000000001"
	if r, err := c.RecordRun(ctx, ref, incidentapi.RunRequest{RunID: "inv-1", Status: "running"}); err != nil || !r.Changed {
		t.Fatalf("run: %+v %v", r, err)
	}
	if _, created, err := c.AddFinding(ctx, ref, incidentapi.FindingRequest{RunID: "inv-1", Kind: "cause", Text: "new"}); err != nil || !created {
		t.Fatalf("new finding: %v %v", created, err)
	}
	if _, created, err := c.AddFinding(ctx, ref, incidentapi.FindingRequest{RunID: "inv-1", Kind: "cause", Text: "again"}); err != nil || created {
		t.Fatalf("repeated finding: %v %v", created, err)
	}
	if r, err := c.AddRecommendation(ctx, ref, incidentapi.RecommendationRequest{RunID: "inv-1", State: "will_fix"}); err != nil || r.Recommendation.State != "will_fix" {
		t.Fatalf("recommendation: %+v %v", r, err)
	}
	want := "/api/v1/incidents/" + ref
	if strings.Join(gotPaths, " ") != strings.Join([]string{want + "/runs", want + "/findings", want + "/findings", want + "/recommendations"}, " ") {
		t.Fatalf("paths = %v", gotPaths)
	}
}

func TestRetriesBusyButNotRefused(t *testing.T) {
	var n atomic.Int32
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"store failed"}`)
			return
		}
		_, _ = io.WriteString(w, `{"run":{"status":"running"},"changed":true}`)
	})
	if _, err := newClient(t, srv.URL).RecordRun(context.Background(), "inc-0000000000000001", incidentapi.RunRequest{}); err != nil || n.Load() != 3 {
		t.Fatalf("err %v after %d calls", err, n.Load())
	}

	n.Store(0)
	srv = newServer(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"error":"run has finished","field":"run_id"}`)
	})
	_, err := newClient(t, srv.URL).RecordRun(context.Background(), "inc-0000000000000001", incidentapi.RunRequest{})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != http.StatusConflict || ae.Field != "run_id" || ae.Message != "run has finished" || n.Load() != 1 {
		t.Fatalf("err %v after %d calls", err, n.Load())
	}
}

func TestGivesUpAfterAttempts(t *testing.T) {
	var n atomic.Int32
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	})
	_, err := newClient(t, srv.URL).Incident(context.Background(), "inc-0000000000000001")
	if !IsStatus(err, http.StatusBadGateway) || n.Load() != DefaultAttempts {
		t.Fatalf("err %v after %d calls", err, n.Load())
	}
}

func TestClientSendsUnescapedHTML(t *testing.T) {
	var body []byte
	srv := newServer(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"finding":{}}`))
	})
	text := strings.Repeat("<a href=\"x\">&amp;</a>", 10)
	if _, _, err := newClient(t, srv.URL).AddFinding(context.Background(), "inc-00000000000000a1", incidentapi.FindingRequest{RunID: "inv-1", Kind: "cause", Text: text}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), `\u003c`) || !strings.Contains(string(body), `<a href=\"x\">&amp;</a>`) || strings.HasSuffix(string(body), "\n") {
		t.Fatalf("body = %s", body)
	}
	var got incidentapi.FindingRequest
	if err := json.Unmarshal(body, &got); err != nil || got.Text != text {
		t.Fatalf("round trip: %v %q", err, got.Text)
	}
}
