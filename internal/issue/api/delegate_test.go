package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

func TestDelegateReadNeedsVerifiedUser(t *testing.T) {
	is := oidctest.New(t)
	v, err := oidc.New(oidc.Config{IssuerURL: is.URL, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup, ApproverGroup: oidctest.ApproverGroup})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, v)
	reads := map[string]int{"/api/v1/issues/iss-0000000000000001": http.StatusNotFound, CreatePath: http.StatusOK}
	for name, c := range map[string]struct {
		user string
		code int
	}{
		"no user token":     {"", http.StatusUnauthorized},
		"garbage":           {"garbage", http.StatusUnauthorized},
		"outside user grp":  {is.Token(t, "eve", oidctest.ApproverGroup), http.StatusForbidden},
		"non-approver user": {is.Token(t, "alice", oidctest.UserGroup), 0},
	} {
		f.userTok = c.user
		for path, ok := range reads {
			want := c.code
			if want == 0 {
				want = ok
			}
			if r := f.do(http.MethodGet, path, wikiToken, "", nil); r.code != want {
				t.Errorf("%s %s: %d %s, want %d", name, path, r.code, r.raw, want)
			}
		}
	}
	f.userTok = ""
	for path, ok := range reads {
		if r := f.do(http.MethodGet, path, testToken, "", nil); r.code != ok {
			t.Fatalf("llm read %s: %d %s", path, r.code, r.raw)
		}
	}
	if testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeUnauthorized)) != 4 ||
		testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeForbidden)) != 2 {
		t.Fatal("read refusals not counted")
	}

	dis := oidctest.New(t)
	dv, err := oidc.New(oidc.Config{IssuerURL: dis.URL, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup})
	if err != nil {
		t.Fatal(err)
	}
	down := newFixtureWith(t, dv)
	dis.FailJWKS(true)
	down.userTok = dis.Token(t, "alice", oidctest.UserGroup)
	for path := range reads {
		if r := down.do(http.MethodGet, path, wikiToken, "", nil); r.code != http.StatusServiceUnavailable {
			t.Fatalf("jwks down %s: %d %s, want 503", path, r.code, r.raw)
		}
	}
	if testutil.ToFloat64(down.metrics.requests.WithLabelValues(OutcomeError)) != 2 {
		t.Fatal("unavailable read not counted")
	}
}

func TestDelegateSubmitIssuerDown(t *testing.T) {
	is := oidctest.New(t)
	v, err := oidc.New(oidc.Config{IssuerURL: is.URL, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, v)
	body, _ := json.Marshal(bug())
	is.FailJWKS(true)
	f.userTok = is.Token(t, "alice", oidctest.UserGroup)
	if r := f.do(http.MethodPost, CreatePath, wikiToken, "application/json", body); r.code != http.StatusServiceUnavailable {
		t.Fatalf("jwks down: %d %s, want 503", r.code, r.raw)
	}
	if len(f.db.rows) != 0 || testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeError)) != 1 {
		t.Fatalf("rows %d, error outcome not counted once", len(f.db.rows))
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	v2, err := oidc.New(oidc.Config{IssuerURL: srv.URL + oidctest.Path, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup})
	if err != nil {
		t.Fatal(err)
	}
	f2 := newFixtureWith(t, v2)
	f2.userTok = "x.y.z"
	if r := f2.do(http.MethodPost, CreatePath, wikiToken, "application/json", body); r.code != http.StatusServiceUnavailable {
		t.Fatalf("discovery down: %d %s, want 503", r.code, r.raw)
	}
}
