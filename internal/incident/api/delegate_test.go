package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/oidc"
	"github.com/IUCLabs/autosre/internal/oidc/oidctest"
)

func delegateFixture(t *testing.T, state string) (*fixture, *oidctest.Issuer) {
	t.Helper()
	is := oidctest.New(t)
	v, err := oidc.New(oidc.Config{IssuerURL: is.URL, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup, ApproverGroup: oidctest.ApproverGroup})
	if err != nil {
		t.Fatal(err)
	}
	return newFixtureWith(t, state, v), is
}

func TestDelegateReadNeedsVerifiedUser(t *testing.T) {
	readPaths := []string{ListPath, strings.Replace(DetailPath, "{ref}", ref, 1)}
	f, is := delegateFixture(t, incident.TriageNew)
	forged := oidctest.SignWith(t, oidctest.NewKey(t), is.KeyID(), is.Claims("mallory", oidctest.UserGroup))
	for name, c := range map[string]struct {
		user string
		code int
	}{
		"no user token":     {"", http.StatusUnauthorized},
		"forged user token": {forged, http.StatusUnauthorized},
		"outside user grp":  {is.Token(t, "eve", oidctest.ApproverGroup), http.StatusForbidden},
		"named as static":   {is.Token(t, "ben", oidctest.UserGroup), http.StatusForbidden},
		"non-approver user": {is.Token(t, "carl", oidctest.UserGroup), http.StatusOK},
	} {
		for _, p := range readPaths {
			if r := f.doAs(t, http.MethodGet, p, wikiTok, c.user, nil); r.code != c.code {
				t.Errorf("%s %s: %d %s, want %d", name, p, r.code, r.body, c.code)
			}
		}
	}
	for _, p := range readPaths {
		if r := f.do(t, http.MethodGet, p, llmTok, nil); r.code != http.StatusOK {
			t.Fatalf("llm %s: %d %s", p, r.code, r.body)
		}
	}
	for _, o := range []string{OutcomeForbidden, OutcomeUnauthorized, OutcomeError} {
		if testutil.ToFloat64(f.metrics.requests.WithLabelValues(o)) != 0 {
			t.Fatalf("list refusal counted as triage outcome %s", o)
		}
	}
	down, dis := delegateFixture(t, incident.TriageNew)
	dis.FailJWKS(true)
	for _, p := range readPaths {
		if r := down.doAs(t, http.MethodGet, p, wikiTok, dis.Token(t, "carl", oidctest.UserGroup), nil); r.code != http.StatusServiceUnavailable {
			t.Fatalf("jwks down %s: %d %s, want 503", p, r.code, r.body)
		}
	}
}

func TestDelegateWriteNeedsVerifiedUser(t *testing.T) {
	f, is := delegateFixture(t, incident.TriageInvestigating)
	forged := oidctest.SignWith(t, oidctest.NewKey(t), is.KeyID(), is.Claims("mallory", oidctest.UserGroup, oidctest.ApproverGroup))
	for name, c := range map[string]struct {
		user string
		code int
	}{
		"no user token":     {"", http.StatusForbidden},
		"forged user token": {forged, http.StatusUnauthorized},
		"outside user grp":  {is.Token(t, "eve", oidctest.ApproverGroup), http.StatusForbidden},
		"non-approver":      {is.Token(t, "carl", oidctest.UserGroup), http.StatusForbidden},
		"named as static":   {is.Token(t, "ben", oidctest.UserGroup, oidctest.ApproverGroup), http.StatusForbidden},
		"named as llm":      {is.Token(t, "investigator", oidctest.UserGroup, oidctest.ApproverGroup), http.StatusForbidden},
	} {
		if r, _ := f.triageAs(t, wikiTok, c.user, TriageRequest{State: incident.TriageWillFix}); r.code != c.code {
			t.Errorf("%s: %d %s, want %d", name, r.code, r.body, c.code)
		}
	}
	if len(f.store.events) != 0 {
		t.Fatalf("refused calls recorded %v", f.store.events)
	}
	r, tr := f.triageAs(t, wikiTok, is.Token(t, "alice", oidctest.UserGroup, oidctest.ApproverGroup), TriageRequest{State: incident.TriageWillFix})
	if r.code != http.StatusOK || !tr.Changed || tr.Incident.TriageActor != "alice" || tr.Incident.TriageActorClass != "human" ||
		tr.Incident.TriageVia != "wiki" || tr.Incident.TriageSubject != "sub-alice" {
		t.Fatalf("approver via wiki: %d %s", r.code, r.body)
	}
	if want := (event{incident.TriageInvestigating, incident.TriageWillFix, "alice", "human", ""}); len(f.store.events) != 1 || f.store.events[0] != want {
		t.Fatalf("events = %v", f.store.events)
	}
	if testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeForbidden)) != 5 ||
		testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeUnauthorized)) != 1 {
		t.Fatal("refusals not counted")
	}
}

func TestDelegateWriteIssuerDown(t *testing.T) {
	f, is := delegateFixture(t, incident.TriageInvestigating)
	is.FailJWKS(true)
	r, _ := f.triageAs(t, wikiTok, is.Token(t, "alice", oidctest.UserGroup, oidctest.ApproverGroup), TriageRequest{State: incident.TriageWillFix})
	if r.code != http.StatusServiceUnavailable {
		t.Fatalf("jwks down: %d %s, want 503", r.code, r.body)
	}
	if len(f.store.events) != 0 || testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeError)) != 1 {
		t.Fatalf("events %v, error outcome not counted once", f.store.events)
	}

	down, _ := delegateFixture(t, incident.TriageInvestigating)
	gone := oidctest.New(t)
	tok := gone.Token(t, "alice", oidctest.UserGroup, oidctest.ApproverGroup)
	if r, _ := down.triageAs(t, wikiTok, tok, TriageRequest{State: incident.TriageWillFix}); r.code != http.StatusUnauthorized {
		t.Fatalf("token from another issuer: %d %s, want 401", r.code, r.body)
	}
}

func TestDelegateWriteDiscoveryDown(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	v, err := oidc.New(oidc.Config{IssuerURL: srv.URL + oidctest.Path, Audience: oidctest.Audience, UserGroup: oidctest.UserGroup})
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWith(t, incident.TriageInvestigating, v)
	if r, _ := f.triageAs(t, wikiTok, "x.y.z", TriageRequest{State: incident.TriageWillFix}); r.code != http.StatusServiceUnavailable {
		t.Fatalf("discovery down: %d %s, want 503", r.code, r.body)
	}
}

func TestUserTokenIgnoredForStaticActors(t *testing.T) {
	f, is := delegateFixture(t, incident.TriageInvestigating)
	approver := is.Token(t, "alice", oidctest.UserGroup, oidctest.ApproverGroup)
	if r, _ := f.triageAs(t, llmTok, approver, TriageRequest{State: incident.TriageWillFix}); r.code != http.StatusForbidden {
		t.Fatalf("llm with an approver's user token: %d %s", r.code, r.body)
	}
	r, tr := f.triageAs(t, humanTok, "garbage", TriageRequest{State: incident.TriageNeedsInfo, Reason: "logs?"})
	if r.code != http.StatusOK || tr.Incident.TriageActor != "sam" {
		t.Fatalf("static human with junk user token: %d %s", r.code, r.body)
	}
	if r, _ := f.triageAs(t, "", approver, TriageRequest{State: incident.TriageWillFix}); r.code != http.StatusUnauthorized {
		t.Fatalf("user token without a bearer: %d", r.code)
	}
}
