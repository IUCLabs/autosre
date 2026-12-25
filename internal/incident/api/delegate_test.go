package api

import (
	"net/http"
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

func TestDelegateReadsAlone(t *testing.T) {
	f, _ := delegateFixture(t, incident.TriageNew)
	if r := f.do(t, http.MethodGet, ListPath, wikiTok, nil); r.code != http.StatusOK {
		t.Fatalf("delegate list: %d %s", r.code, r.body)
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
		"non-approver":      {is.Token(t, "sam", oidctest.UserGroup), http.StatusForbidden},
	} {
		if r, _ := f.triageAs(t, wikiTok, c.user, TriageRequest{State: incident.TriageWillFix}); r.code != c.code {
			t.Errorf("%s: %d %s, want %d", name, r.code, r.body, c.code)
		}
	}
	if len(f.store.events) != 0 {
		t.Fatalf("refused calls recorded %v", f.store.events)
	}
	r, tr := f.triageAs(t, wikiTok, is.Token(t, "alice", oidctest.UserGroup, oidctest.ApproverGroup), TriageRequest{State: incident.TriageWillFix})
	if r.code != http.StatusOK || !tr.Changed || tr.Incident.TriageActor != "alice" || tr.Incident.TriageActorClass != "human" {
		t.Fatalf("approver via wiki: %d %s", r.code, r.body)
	}
	if want := (event{incident.TriageInvestigating, incident.TriageWillFix, "alice", "human", ""}); len(f.store.events) != 1 || f.store.events[0] != want {
		t.Fatalf("events = %v", f.store.events)
	}
	if testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeForbidden)) != 3 ||
		testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeUnauthorized)) != 1 {
		t.Fatal("refusals not counted")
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
