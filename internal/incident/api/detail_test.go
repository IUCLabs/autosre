package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/providertest"
)

// Get serves a detail with a fixed timeline; Detail.View is the stored incident; also runs in the same call, as in one transaction.
func (m *memStore) Get(ctx context.Context, r string, also func(context.Context, pgx.Tx) error) (incident.Detail, error) {
	m.mu.Lock()
	if m.err != nil {
		m.mu.Unlock()
		return incident.Detail{}, m.err
	}
	v, ok := m.byRef[r]
	if !ok {
		m.mu.Unlock()
		return incident.Detail{}, incident.ErrNotFound
	}
	d := incident.Detail{View: *v, Events: []incident.TimelineEvent{{Kind: incident.EventTriage, To: incident.TriageNew, Actor: "autosre", ActorClass: "system", CreatedAt: clock}}}
	d.Runs, d.Findings, d.Recommendations = m.inv.detail(r)
	m.mu.Unlock()
	if also != nil {
		if err := also(ctx, nil); err != nil {
			return incident.Detail{}, err
		}
	}
	return d, nil
}

type memIssues struct {
	mu      sync.Mutex
	filters []issue.ListFilter
	rows    []issue.Summary
	err     error
}

func (m *memIssues) ListIn(_ context.Context, _ pgx.Tx, f issue.ListFilter) ([]issue.Summary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.filters = append(m.filters, f)
	if m.err != nil {
		return nil, m.err
	}
	if len(m.rows) > f.Limit {
		return m.rows[:f.Limit], nil
	}
	return m.rows, nil
}

func testTargets(t *testing.T) *issue.Targets {
	t.Helper()
	reg, err := provider.NewRegistry(providertest.New("github", time.Now))
	if err != nil {
		t.Fatal(err)
	}
	targets, err := issue.NewTargets(reg, []provider.Target{{Provider: "github", Path: "IUCLabs/argocd-apps"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return targets
}

func (f *fixture) detail(t *testing.T, token string) (reply, DetailResponse) {
	t.Helper()
	r := f.do(t, http.MethodGet, "/api/v1/incidents/"+ref, token, nil)
	var d DetailResponse
	if r.code == http.StatusOK {
		if err := json.Unmarshal(r.body, &d); err != nil {
			t.Fatal(err)
		}
	}
	return r, d
}

// Every token class may read, as for the list: a read changes nothing, so it needs no approver right.
func TestDetailShowsIncidentTimelineIssuesAndSuggestion(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	f.store.byRef[ref].Annotations = map[string]string{IssueRepoAnnotation: " IUCLabs/argocd-apps ", PublicSummaryAnnotation: "Pods restart in a loop"}
	f.issues.rows = []issue.Summary{{Ref: "iss-0000000000000001", State: "held", Title: "bug: restarts", IncidentRef: ref}}
	for _, tok := range []string{llmTok, humanTok, approverTok} {
		r, d := f.detail(t, tok)
		if r.code != http.StatusOK {
			t.Fatalf("detail: %d %s", r.code, r.body)
		}
		if d.Incident.Ref != ref || d.Incident.TriageState != incident.TriageInvestigating || len(d.Events) != 1 || d.Events[0].To != incident.TriageNew {
			t.Fatalf("detail = %+v", d)
		}
		if len(d.Issues) != 1 || d.Issues[0].Ref != "iss-0000000000000001" || d.IssuesTruncated || d.EventsTruncated {
			t.Fatalf("issues = %+v", d.Issues)
		}
		if want := (Suggestion{Target: "github:IUCLabs/argocd-apps", TargetAllowed: true, Summary: "Pods restart in a loop"}); d.Suggested != want {
			t.Fatalf("suggested = %+v", d.Suggested)
		}
	}
	if want := (issue.ListFilter{IncidentRef: ref, Limit: DetailIssues + 1}); !reflect.DeepEqual(f.issues.filters[0], want) {
		t.Fatalf("issue filter = %+v", f.issues.filters[0])
	}
	if len(f.store.events) != 0 {
		t.Fatalf("a read recorded events: %v", f.store.events)
	}
}

func TestDetailTruncatesIssues(t *testing.T) {
	f := newFixture(t, incident.TriageWillFix)
	for range DetailIssues + 5 {
		f.issues.rows = append(f.issues.rows, issue.Summary{Ref: "iss-0000000000000001", State: "pending"})
	}
	r, d := f.detail(t, humanTok)
	if r.code != http.StatusOK || len(d.Issues) != DetailIssues || !d.IssuesTruncated {
		t.Fatalf("detail: %d issues=%d truncated=%v", r.code, len(d.Issues), d.IssuesTruncated)
	}
}

func TestSuggest(t *testing.T) {
	h := &Handler{o: Options{Targets: testTargets(t)}}
	for name, c := range map[string]struct {
		ann  map[string]string
		want Suggestion
	}{
		"none":               {nil, Suggestion{}},
		"allowlist spelling": {map[string]string{IssueRepoAnnotation: "github:iuclabs/ARGOCD-apps"}, Suggestion{Target: "github:IUCLabs/argocd-apps", TargetAllowed: true}},
		"not allowed":        {map[string]string{IssueRepoAnnotation: "IUCLabs/vmalerts"}, Suggestion{Target: "github:IUCLabs/vmalerts"}},
		"unknown provider":   {map[string]string{IssueRepoAnnotation: "gitlab:a/b"}, Suggestion{Target: "gitlab:a/b"}},
		"unparseable":        {map[string]string{IssueRepoAnnotation: "../etc", PublicSummaryAnnotation: " s "}, Suggestion{Summary: "s"}},
	} {
		if got := h.suggest(c.ann); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	h.o.Targets = nil
	if got := h.suggest(map[string]string{IssueRepoAnnotation: "IUCLabs/argocd-apps"}); got.TargetAllowed || got.Target != "github:IUCLabs/argocd-apps" {
		t.Fatalf("no provider configured: %+v", got)
	}
}

func TestDetailErrors(t *testing.T) {
	f := newFixture(t, incident.TriageNew)
	if r := f.do(t, http.MethodGet, "/api/v1/incidents/"+ref, "", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.code)
	}
	for _, p := range []string{"/api/v1/incidents/" + otherRef, "/api/v1/incidents/iss-0000000000000001", "/api/v1/incidents/INC-00000000000000AA"} {
		if r := f.do(t, http.MethodGet, p, llmTok, nil); r.code != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.code)
		}
	}
	f.issues.err = errors.New("db down")
	if r, _ := f.detail(t, llmTok); r.code != http.StatusServiceUnavailable {
		t.Fatalf("issue store failure: %d", r.code)
	}
	f.store.err = errors.New("db down")
	if r, _ := f.detail(t, llmTok); r.code != http.StatusServiceUnavailable || strings.Contains(string(r.body), "db down") {
		t.Fatalf("store failure: %d %s", r.code, r.body)
	}
}

func TestListSearchParameters(t *testing.T) {
	f := newFixture(t, incident.TriageNew)
	r := f.do(t, http.MethodGet, ListPath+"?q=+disk%20full+&label=alertname%3DKubePodCrashLooping&label=namespace%3D", llmTok, nil)
	if r.code != http.StatusOK {
		t.Fatalf("search: %d %s", r.code, r.body)
	}
	got := f.store.filters[0]
	if got.Query != "disk full" || !reflect.DeepEqual(got.Labels, map[string]string{"alertname": "KubePodCrashLooping", "namespace": ""}) {
		t.Fatalf("filter = %+v", got)
	}
	tooMany := ""
	for range MaxLabelFilters + 1 {
		tooMany += "&label=a%3Db"
	}
	for q, field := range map[string]string{
		"?q=":                                   "q",
		"?q=%20%20":                             "q",
		"?q=" + strings.Repeat("x", MaxQuery+1): "q",
		"?q=a%0Ab":                              "q",
		"?q=a&q=b":                              "q",
		"?label=alertname":                      "label",
		"?label=1bad%3Dx":                       "label",
		"?label=a%3Dx&label=a%3Dy":              "label",
		"?label=a%3D%00":                        "label",
		"?label=a%3D" + strings.Repeat("v", MaxLabelValue+1): "label",
		"?x=1" + tooMany:       "x",
		"?state=new" + tooMany: "label",
	} {
		r := f.do(t, http.MethodGet, ListPath+q, llmTok, nil)
		var e errorBody
		_ = json.Unmarshal(r.body, &e)
		if r.code != http.StatusBadRequest || e.Field != field {
			t.Errorf("%.60s: %d %s", q, r.code, r.body)
		}
	}
	if len(f.store.filters) != 1 {
		t.Fatalf("refused searches reached the store: %d", len(f.store.filters))
	}
}
