package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/incident"
)

func personaServer(t *testing.T, status int, body []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFetchPersona(t *testing.T) {
	srv := personaServer(t, http.StatusOK, []byte("You are a careful SRE.\n"))
	b, err := FetchPersona(context.Background(), srv.Client(), srv.URL)
	if err != nil || string(b) != "You are a careful SRE.\n" {
		t.Fatalf("persona %q: %v", b, err)
	}
	if b, err := FetchPersona(context.Background(), srv.Client(), personaServer(t, http.StatusOK, []byte(strings.Repeat("a", MaxPersonaBytes))).URL); err != nil || len(b) != MaxPersonaBytes {
		t.Fatalf("persona at the cap: %d %v", len(b), err)
	}
	for name, c := range map[string]struct {
		status int
		body   []byte
		want   string
	}{
		"not found":  {http.StatusNotFound, []byte("nope"), "status 404"},
		"no content": {http.StatusNoContent, nil, "status 204"},
		"oversize":   {http.StatusOK, []byte(strings.Repeat("a", MaxPersonaBytes+1)), "larger than"},
		"empty":      {http.StatusOK, []byte(" \n"), "empty"},
		"bad utf8":   {http.StatusOK, []byte("persona \xff\xfe"), "UTF-8"},
		"nul":        {http.StatusOK, []byte("persona\x00"), "NUL"},
	} {
		srv := personaServer(t, c.status, c.body)
		if _, err := FetchPersona(context.Background(), srv.Client(), srv.URL); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
}

func TestFetchPersonaTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer srv.Close()
	defer close(release)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := FetchPersona(ctx, srv.Client(), srv.URL+"/p.md?token=secret")
	if !errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v, want deadline exceeded without the url", err)
	}
}

func TestInvestigateAppendsPersona(t *testing.T) {
	srv := personaServer(t, http.StatusOK, []byte("persona text"))
	dir := t.TempDir()
	api := &fakeAPI{detail: detail(incident.RunQueued)}
	r := &fakeRunner{answer: goodAnswer}
	o := opts(api, r)
	o.PersonaURL, o.HTTPClient, o.TempDir = srv.URL, srv.Client(), dir
	if err := Investigate(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if r.persona != "persona text" || filepath.Dir(r.file) != dir || !strings.Contains(r.prompt, testRef) {
		t.Fatalf("runner got persona %q in %q", r.persona, r.file)
	}
	if _, err := os.Stat(r.file); !os.IsNotExist(err) {
		t.Fatalf("persona file left behind: %v", err)
	}

	r = &fakeRunner{answer: goodAnswer}
	if err := Investigate(context.Background(), opts(&fakeAPI{detail: detail(incident.RunQueued)}, r)); err != nil || r.file != "" {
		t.Fatalf("no persona url passed a persona file %q: %v", r.file, err)
	}
}

func TestInvestigateFailsOnPersonaFetch(t *testing.T) {
	srv := personaServer(t, http.StatusForbidden, nil)
	api := &fakeAPI{detail: detail(incident.RunQueued)}
	r := &fakeRunner{answer: goodAnswer}
	o := opts(api, r)
	o.PersonaURL, o.HTTPClient, o.TempDir = srv.URL, srv.Client(), t.TempDir()
	err := Investigate(context.Background(), o)
	if err == nil || !strings.Contains(err.Error(), "persona: status 403") {
		t.Fatalf("err = %v", err)
	}
	if api.statuses() != "running,failed" || !strings.Contains(api.runs[1].Error, "persona") || r.prompt != "" {
		t.Fatalf("statuses %s runs %+v prompt %q", api.statuses(), api.runs, r.prompt)
	}
}
