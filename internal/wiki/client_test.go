package wiki

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	c, err := NewClient("https://autosre.example/", "0123456789abcdef-wiki", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("transport %T would use a proxy", c.http.Transport)
	}
	if tr == http.DefaultTransport {
		t.Fatal("client shares and would mutate the default transport")
	}
}

func rawServer(t *testing.T, body string) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, delegateTok, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTranscriptsDecodeSessionBySession(t *testing.T) {
	c := rawServer(t, ` {"later":{"x":[1]},"run_id":"inv-1","transcripts":[{"seq":1,"output":"a"},{"seq":2,"output":"b"}]}`+"\n")
	got, err := c.Transcripts(context.Background(), userTok, ref, runID)
	if err != nil {
		t.Fatal(err)
	}
	if got.RunID != runID || len(got.Transcripts) != 2 || got.Transcripts[1].Seq != 2 || got.Transcripts[1].Output != "b" {
		t.Fatalf("decoded %+v", got)
	}
	none, err := rawServer(t, `{"run_id":"inv-1","transcripts":null}`).Transcripts(context.Background(), userTok, ref, runID)
	if err != nil || none.Transcripts != nil {
		t.Fatalf("null transcripts: %+v %v", none, err)
	}
}

func TestTranscriptsRefuseMalformedAnswers(t *testing.T) {
	for name, body := range map[string]string{
		"trailing data":     `{"run_id":"inv-1","transcripts":[]} {}`,
		"not a list":        `{"transcripts":{"seq":1}}`,
		"not an object":     `["inv-1"]`,
		"cut short":         `{"run_id":"inv-1","transcripts":[{"seq":1`,
		"bad session field": `{"transcripts":[{"seq":"one"}]}`,
	} {
		if _, err := rawServer(t, body).Transcripts(context.Background(), userTok, ref, runID); err == nil || !strings.Contains(err.Error(), "decode autosre api answer") {
			t.Errorf("%s: err %v", name, err)
		}
	}
}

func TestClientRefusesAnswerPastItsCap(t *testing.T) {
	c := rawServer(t, `{"incidents":[],"x":"`+strings.Repeat("a", maxResponse)+`"}`)
	if _, err := c.ListIncidents(context.Background(), userTok, nil); !errors.Is(err, errTooLarge) {
		t.Fatalf("err %v", err)
	}
	trailing := rawServer(t, `{"incidents":[]}`+strings.Repeat(" ", maxResponse))
	if _, err := trailing.ListIncidents(context.Background(), userTok, nil); !errors.Is(err, errTooLarge) {
		t.Fatalf("padding past the cap: err %v", err)
	}
	exact := rawServer(t, `{"incidents":[]}`+strings.Repeat(" ", maxResponse-len(`{"incidents":[]}`)))
	if _, err := exact.ListIncidents(context.Background(), userTok, nil); err != nil {
		t.Fatalf("answer at the cap: %v", err)
	}
}
