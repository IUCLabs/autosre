package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/oidc"
	"github.com/IUCLabs/autosre/internal/oidc/oidctest"
)

func TestDelegateSubmitNeedsVerifiedUser(t *testing.T) {
	is := oidctest.New(t)
	v, err := oidc.New(oidc.Config{IssuerURL: is.URL, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup, ApproverGroup: oidctest.ApproverGroup})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, v)
	body, _ := json.Marshal(bug())
	expired := is.Claims("alice", oidctest.UserGroup)
	expired["exp"] = int64(1)
	for name, c := range map[string]struct {
		user string
		code int
	}{
		"no user token":    {"", http.StatusForbidden},
		"expired":          {is.Sign(t, expired), http.StatusUnauthorized},
		"outside user grp": {is.Token(t, "eve"), http.StatusForbidden},
	} {
		f.userTok = c.user
		if r := f.do(http.MethodPost, CreatePath, wikiToken, "application/json", body); r.code != c.code {
			t.Errorf("%s: %d %s, want %d", name, r.code, r.raw, c.code)
		}
	}
	if len(f.db.rows) != 0 {
		t.Fatalf("refused submissions stored: %d", len(f.db.rows))
	}
	f.userTok = ""
	if r := f.do(http.MethodGet, "/api/v1/issues/iss-0000000000000001", wikiToken, "", nil); r.code != http.StatusNotFound {
		t.Fatalf("delegate read alone: %d %s", r.code, r.raw)
	}
	f.userTok = is.Token(t, "alice", oidctest.UserGroup)
	if r := f.do(http.MethodPost, CreatePath, wikiToken, "application/json", body); r.code != http.StatusAccepted {
		t.Fatalf("delegate with user: %d %s", r.code, r.raw)
	}
	f.userTok = "garbage"
	b2, _ := json.Marshal(with(bug(), "idempotency_key", "inc-1:bug:2"))
	if r := f.do(http.MethodPost, CreatePath, testToken, "application/json", b2); r.code != http.StatusAccepted {
		t.Fatalf("llm with junk user token: %d %s", r.code, r.raw)
	}
	if testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeForbidden)) != 2 {
		t.Fatal("forbidden not counted")
	}
}
