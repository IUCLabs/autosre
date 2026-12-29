package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/oidc/oidctest"
)

type memRun struct {
	incident.Run
	ref         string
	recommended bool
}

// memInvestigation keeps runs, findings and recommendations with the store's ownership, status and cap rules.
type memInvestigation struct {
	runs     []*memRun
	findings []incident.Finding
	recs     []incident.Recommendation
	refs     []string
	notes    []event
}

func (m *memInvestigation) detail(ref string) ([]incident.Run, []incident.Finding, []incident.Recommendation) {
	runs, findings, recs := []incident.Run{}, []incident.Finding{}, []incident.Recommendation{}
	for _, r := range m.runs {
		if r.ref == ref {
			runs = append(runs, r.Run)
		}
	}
	for i, f := range m.findings {
		if m.refs[i] == ref {
			findings = append(findings, f)
		}
	}
	return runs, findings, append(recs, m.recs...)
}

func (m *memStore) investigable(ref string) (*incident.View, error) {
	if m.err != nil {
		return nil, m.err
	}
	v, ok := m.byRef[ref]
	if !ok {
		return nil, incident.ErrNotFound
	}
	return v, nil
}

func (m *memStore) run(ref, id string) *memRun {
	for _, r := range m.inv.runs {
		if r.ref == ref && r.RunID == id {
			return r
		}
	}
	return nil
}

func (m *memStore) note(v *incident.View, class, actor, reason string) {
	m.inv.notes = append(m.inv.notes, event{v.TriageState, v.TriageState, actor, class, reason})
}

func (m *memStore) RecordRun(_ context.Context, u incident.RunUpdate) (incident.Run, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !incident.MayInvestigate(u.Actor) && !incident.MayFailRun(u.Actor, u.Status) {
		return incident.Run{}, false, incident.ErrActorClass
	}
	v, err := m.investigable(u.Ref)
	if err != nil {
		return incident.Run{}, false, err
	}
	r := m.run(u.Ref, u.RunID)
	from := ""
	if r == nil && !incident.MayInvestigate(u.Actor) {
		return incident.Run{}, false, incident.ErrRunNotFound
	}
	if r != nil {
		if !incident.OwnsRun(r.Run, u.Actor) && !incident.MayFailRun(u.Actor, u.Status) {
			return incident.Run{}, false, incident.ErrRunOwner
		}
		from = r.Status
	}
	changed, err := incident.CheckRunStatus(from, u.Status)
	if err != nil {
		return incident.Run{}, false, err
	}
	if !changed {
		return r.Run, false, nil
	}
	if r == nil {
		r = &memRun{ref: u.Ref, Run: incident.Run{RunID: u.RunID, Actor: u.Actor.Name, ActorClass: string(u.Actor.Class), Via: u.Actor.Via, Subject: u.Actor.Subject, CreatedAt: clock}}
		m.inv.runs = append(m.inv.runs, r)
	}
	r.Status, r.Error, r.UpdatedAt = u.Status, u.Error, clock
	m.note(v, string(u.Actor.Class), u.Actor.Name, "run "+u.RunID+" "+u.Status)
	return r.Run, true, nil
}

func (m *memStore) openRun(ref, id string, a auth.Actor) (*memRun, error) {
	r := m.run(ref, id)
	switch {
	case r == nil:
		return nil, incident.ErrRunNotFound
	case !incident.OwnsRun(r.Run, a):
		return nil, incident.ErrRunOwner
	case incident.RunFinished(r.Status):
		return nil, incident.ErrRunFinished
	}
	return r, nil
}

func (m *memStore) AddFinding(_ context.Context, f incident.NewFinding) (incident.Finding, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !incident.MayInvestigate(f.Actor) {
		return incident.Finding{}, false, incident.ErrActorClass
	}
	if f.RunID == "" && f.Actor.Class == auth.ClassLLM {
		return incident.Finding{}, false, incident.ErrRunRequired
	}
	v, err := m.investigable(f.Ref)
	if err != nil {
		return incident.Finding{}, false, err
	}
	if f.RunID != "" {
		if _, err := m.openRun(f.Ref, f.RunID, f.Actor); err != nil {
			return incident.Finding{}, false, err
		}
	}
	ev := f.Evidence
	if ev == nil {
		ev = []incident.Evidence{}
	}
	llm := 0
	for i, g := range m.inv.findings {
		if m.inv.refs[i] == f.Ref && g.RunID == f.RunID && g.Kind == f.Kind && g.Text == f.Text && reflect.DeepEqual(g.Evidence, ev) &&
			g.Actor == f.Actor.Name && g.ActorClass == string(f.Actor.Class) {
			return g, false, nil
		}
		if m.inv.refs[i] == f.Ref && g.ActorClass == string(auth.ClassLLM) {
			llm++
		}
	}
	if f.Actor.Class == auth.ClassLLM && llm >= incident.MaxFindings {
		return incident.Finding{}, false, incident.ErrTooMany
	}
	out := incident.Finding{RunID: f.RunID, Kind: f.Kind, Text: f.Text, Evidence: ev, Actor: f.Actor.Name, ActorClass: string(f.Actor.Class), Via: f.Actor.Via, CreatedAt: clock}
	m.inv.findings, m.inv.refs = append(m.inv.findings, out), append(m.inv.refs, f.Ref)
	m.note(v, string(f.Actor.Class), f.Actor.Name, f.Kind+" finding")
	return out, true, nil
}

func (m *memStore) AddRecommendation(_ context.Context, c incident.NewRecommendation) (incident.Recommendation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !incident.MayInvestigate(c.Actor) {
		return incident.Recommendation{}, incident.ErrActorClass
	}
	v, err := m.investigable(c.Ref)
	if err != nil {
		return incident.Recommendation{}, err
	}
	r, err := m.openRun(c.Ref, c.RunID, c.Actor)
	if err != nil {
		return incident.Recommendation{}, err
	}
	if _, ok := m.byRef[c.DuplicateOf]; c.DuplicateOf != "" && !ok {
		return incident.Recommendation{}, incident.ErrTargetNotFound
	}
	if r.recommended {
		return incident.Recommendation{}, incident.ErrRecommended
	}
	r.recommended = true
	out := incident.Recommendation{RunID: c.RunID, State: c.State, DuplicateOf: c.DuplicateOf, Rationale: c.Rationale, Confidence: c.Confidence,
		Actor: c.Actor.Name, ActorClass: string(c.Actor.Class), Via: c.Actor.Via, CreatedAt: clock}
	m.inv.recs = append(m.inv.recs, out)
	m.note(v, string(c.Actor.Class), c.Actor.Name, "recommends "+c.State)
	return out, nil
}

func (f *fixture) post(t *testing.T, path, token, userTok string, body any) reply {
	t.Helper()
	return f.doAs(t, http.MethodPost, strings.Replace(path, "{ref}", ref, 1), token, userTok, body)
}

func decodeAs[T any](t *testing.T, r reply) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(r.body, &out); err != nil {
		t.Fatalf("decode %s: %v", r.body, err)
	}
	return out
}

func invCount(f *fixture, endpoint, outcome string) float64 {
	return testutil.ToFloat64(f.metrics.investigation.WithLabelValues(endpoint, outcome))
}

// The phase 4 check: an llm token adds findings and a will_fix recommendation, the incident does not move, and the llm still cannot set will_fix.
func TestLLMRecordsInvestigation(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	steps := []struct {
		path string
		body any
		code int
	}{
		{RunsPath, RunRequest{RunID: "inv-1", Status: incident.RunQueued}, http.StatusOK},
		{RunsPath, RunRequest{RunID: "inv-1", Status: incident.RunRunning}, http.StatusOK},
		{FindingsPath, FindingRequest{RunID: "inv-1", Kind: "cause", Text: "disk full on the node\nlogs rotate hourly",
			Evidence: []incident.Evidence{{Type: "metrics", Ref: `node_filesystem_avail_bytes{mountpoint="/"} == 0`}, {Type: "incident", Ref: otherRef}}}, http.StatusCreated},
		{RecommendationsPath, RecommendationRequest{RunID: "inv-1", State: incident.TriageWillFix, Rationale: "raise the log rotation limit", Confidence: "high"}, http.StatusCreated},
	}
	for i, s := range steps {
		if r := f.post(t, s.path, llmTok, "", s.body); r.code != s.code {
			t.Fatalf("step %d %s: %d %s", i, s.path, r.code, r.body)
		}
	}
	r := f.post(t, RecommendationsPath, llmTok, "", RecommendationRequest{RunID: "inv-1", State: incident.TriageWontFix, Rationale: "changed my mind", Confidence: "low"})
	if r.code != http.StatusConflict {
		t.Fatalf("second recommendation: %d %s", r.code, r.body)
	}
	if r, _ := f.triage(t, llmTok, TriageRequest{State: incident.TriageWillFix}); r.code != http.StatusForbidden {
		t.Fatalf("llm will_fix after recommending it: %d %s", r.code, r.body)
	}
	if r := f.post(t, RunsPath, llmTok, "", RunRequest{RunID: "inv-1", Status: incident.RunSucceeded}); r.code != http.StatusOK {
		t.Fatalf("succeed: %d %s", r.code, r.body)
	}

	r, d := f.detail(t, humanTok)
	if r.code != http.StatusOK {
		t.Fatalf("detail: %d %s", r.code, r.body)
	}
	if d.Incident.TriageState != incident.TriageInvestigating || len(f.store.events) != 0 {
		t.Fatalf("recommendation moved the incident: %s, events %v", d.Incident.TriageState, f.store.events)
	}
	if len(d.Runs) != 1 || d.Runs[0].Status != incident.RunSucceeded || d.Runs[0].ActorClass != "llm" {
		t.Fatalf("runs = %+v", d.Runs)
	}
	if len(d.Findings) != 1 || d.Findings[0].Kind != "cause" || len(d.Findings[0].Evidence) != 2 || d.Findings[0].Actor != "investigator" {
		t.Fatalf("findings = %+v", d.Findings)
	}
	if len(d.Recommendations) != 1 || d.Recommendations[0].State != incident.TriageWillFix || d.Recommendations[0].ActorClass != "llm" {
		t.Fatalf("recommendations = %+v", d.Recommendations)
	}
	if len(f.store.inv.notes) != 5 {
		t.Fatalf("notes = %v", f.store.inv.notes)
	}
	for _, n := range f.store.inv.notes {
		if n.class != "llm" || n.from != incident.TriageInvestigating || n.to != incident.TriageInvestigating {
			t.Fatalf("note %+v", n)
		}
	}
	if invCount(f, endpointRun, OutcomeChanged) != 3 || invCount(f, endpointFinding, OutcomeCreated) != 1 ||
		invCount(f, endpointRecommendation, OutcomeCreated) != 1 || invCount(f, endpointRecommendation, OutcomeConflict) != 1 {
		t.Fatal("investigation metrics not recorded")
	}
}

func TestDetailHasEmptyInvestigation(t *testing.T) {
	f := newFixture(t, incident.TriageNew)
	r := f.do(t, http.MethodGet, "/api/v1/incidents/"+ref, llmTok, nil)
	for _, k := range []string{`"runs":[]`, `"findings":[]`, `"recommendations":[]`} {
		if !strings.Contains(string(r.body), k) {
			t.Fatalf("detail lacks %s: %s", k, r.body)
		}
	}
}

func TestHumanFindingWithoutRun(t *testing.T) {
	f := newFixture(t, incident.TriageNew)
	r := f.post(t, FindingsPath, humanTok, "", FindingRequest{Kind: "observation", Text: "only the canary is affected"})
	if r.code != http.StatusCreated {
		t.Fatalf("human finding: %d %s", r.code, r.body)
	}
	got := decodeAs[FindingResponse](t, r).Finding
	if got.RunID != "" || got.ActorClass != "human" || got.Evidence == nil {
		t.Fatalf("finding = %+v", got)
	}
	if r := f.post(t, RecommendationsPath, humanTok, "", RecommendationRequest{State: incident.TriageNeedsInfo, Rationale: "x", Confidence: "low"}); r.code != http.StatusBadRequest {
		t.Fatalf("recommendation without run: %d %s", r.code, r.body)
	}
}

func TestInvestigationRunRules(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	must := func(path, tok string, body any, code int, field string) {
		t.Helper()
		r := f.post(t, path, tok, "", body)
		if r.code != code {
			t.Fatalf("%s %+v: %d %s, want %d", path, body, r.code, r.body, code)
		}
		if field != "" && decodeAs[errorBody](t, r).Field != field {
			t.Fatalf("%s %+v: %s, want field %s", path, body, r.body, field)
		}
	}
	must(RunsPath, llmTok, RunRequest{RunID: "r1", Status: incident.RunSucceeded}, http.StatusConflict, "status")
	must(RunsPath, llmTok, RunRequest{RunID: "r1", Status: incident.RunRunning}, http.StatusOK, "")
	if r := f.post(t, RunsPath, llmTok, "", RunRequest{RunID: "r1", Status: incident.RunRunning}); r.code != http.StatusOK || decodeAs[RunResponse](t, r).Changed {
		t.Fatalf("repeat status: %d %s", r.code, r.body)
	}
	must(RunsPath, llmTok, RunRequest{RunID: "r1", Status: incident.RunQueued}, http.StatusConflict, "status")
	must(RunsPath, humanTok, RunRequest{RunID: "r1", Status: incident.RunSucceeded}, http.StatusForbidden, "run_id")
	must(FindingsPath, humanTok, FindingRequest{RunID: "r1", Kind: "impact", Text: "x"}, http.StatusForbidden, "run_id")
	must(RecommendationsPath, approverTok, RecommendationRequest{RunID: "r1", State: incident.TriageWontFix, Rationale: "x", Confidence: "low"}, http.StatusForbidden, "run_id")
	must(FindingsPath, llmTok, FindingRequest{RunID: "nope", Kind: "impact", Text: "x"}, http.StatusBadRequest, "run_id")
	must(RecommendationsPath, llmTok, RecommendationRequest{RunID: "r1", State: incident.TriageDuplicate, DuplicateOf: "inc-00000000000000cc", Rationale: "x", Confidence: "low"}, http.StatusBadRequest, "duplicate_of")
	must(RunsPath, llmTok, RunRequest{RunID: "r1", Status: incident.RunFailed, Error: "budget exhausted"}, http.StatusOK, "")
	must(FindingsPath, llmTok, FindingRequest{RunID: "r1", Kind: "impact", Text: "late"}, http.StatusConflict, "run_id")
	must(RecommendationsPath, llmTok, RecommendationRequest{RunID: "r1", State: incident.TriageNeedsInfo, Rationale: "late", Confidence: "low"}, http.StatusConflict, "run_id")
	must(RunsPath, llmTok, RunRequest{RunID: "r1", Status: incident.RunRunning}, http.StatusConflict, "run_id")
	if len(f.store.events) != 0 {
		t.Fatalf("triage events %v", f.store.events)
	}
}

func TestInvestigationValidation(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	if r := f.post(t, RunsPath, llmTok, "", RunRequest{RunID: "r1", Status: incident.RunRunning}); r.code != http.StatusOK {
		t.Fatalf("run: %d %s", r.code, r.body)
	}
	long := strings.Repeat("a", MaxFindingText+1)
	manyEvidence := make([]incident.Evidence, MaxEvidence+1)
	for i := range manyEvidence {
		manyEvidence[i] = incident.Evidence{Type: "logs", Ref: "q"}
	}
	for name, c := range map[string]struct {
		path  string
		body  any
		field string
	}{
		"run no id":           {RunsPath, RunRequest{Status: incident.RunQueued}, "run_id"},
		"run bad id":          {RunsPath, RunRequest{RunID: "Bad_ID", Status: incident.RunQueued}, "run_id"},
		"run bad status":      {RunsPath, RunRequest{RunID: "r2", Status: "done"}, "status"},
		"failed no error":     {RunsPath, RunRequest{RunID: "r1", Status: incident.RunFailed}, "error"},
		"error not failed":    {RunsPath, RunRequest{RunID: "r1", Status: incident.RunSucceeded, Error: "x"}, "error"},
		"run unknown field":   {RunsPath, `{"run_id":"r1","status":"running","state":"will_fix"}`, "state"},
		"finding bad kind":    {FindingsPath, FindingRequest{Kind: "guess", Text: "x"}, "kind"},
		"finding no text":     {FindingsPath, FindingRequest{Kind: "impact", Text: "  "}, "text"},
		"finding too long":    {FindingsPath, FindingRequest{Kind: "impact", Text: long}, "text"},
		"finding control":     {FindingsPath, FindingRequest{Kind: "impact", Text: "a\x1b[31mb"}, "text"},
		"finding invisible":   {FindingsPath, FindingRequest{Kind: "impact", Text: "a\u202eb"}, "text"},
		"finding cr":          {FindingsPath, FindingRequest{Kind: "impact", Text: "a\rb"}, "text"},
		"too much evidence":   {FindingsPath, FindingRequest{Kind: "impact", Text: "x", Evidence: manyEvidence}, "evidence"},
		"evidence bad type":   {FindingsPath, FindingRequest{Kind: "impact", Text: "x", Evidence: []incident.Evidence{{Type: "shell", Ref: "ls"}}}, "evidence[0].type"},
		"evidence two lines":  {FindingsPath, FindingRequest{Kind: "impact", Text: "x", Evidence: []incident.Evidence{{Type: "logs", Ref: "a\nb"}}}, "evidence[0].ref"},
		"evidence self":       {FindingsPath, FindingRequest{Kind: "impact", Text: "x", Evidence: []incident.Evidence{{Type: "incident", Ref: ref}}}, "evidence[0].ref"},
		"evidence bad link":   {FindingsPath, FindingRequest{Kind: "impact", Text: "x", Evidence: []incident.Evidence{{Type: "link", Ref: "javascript:alert(1)"}}}, "evidence[0].ref"},
		"evidence creds":      {FindingsPath, FindingRequest{Kind: "impact", Text: "x", Evidence: []incident.Evidence{{Type: "link", Ref: "https://u:p@example.com/"}}}, "evidence[0].ref"},
		"evidence wrong type": {FindingsPath, `{"kind":"impact","text":"x","evidence":"logs"}`, "evidence"},
		"rec no run":          {RecommendationsPath, RecommendationRequest{State: incident.TriageWontFix, Rationale: "x", Confidence: "low"}, "run_id"},
		"rec fixed":           {RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageFixed, Rationale: "x", Confidence: "low"}, "state"},
		"rec dup no target":   {RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageDuplicate, Rationale: "x", Confidence: "low"}, "duplicate_of"},
		"rec target not dup":  {RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageWontFix, DuplicateOf: otherRef, Rationale: "x", Confidence: "low"}, "duplicate_of"},
		"rec dup self":        {RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageDuplicate, DuplicateOf: ref, Rationale: "x", Confidence: "low"}, "duplicate_of"},
		"rec confidence":      {RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageWontFix, Rationale: "x", Confidence: "0.9"}, "confidence"},
		"rec no rationale":    {RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageWontFix, Confidence: "low"}, "rationale"},
		"rec rationale long":  {RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageWontFix, Rationale: strings.Repeat("b", MaxRationale+1), Confidence: "low"}, "rationale"},
		"trailing data":       {FindingsPath, `{"run_id":"r1","kind":"impact","text":"x"} {}`, "body"},
		"trailing brace":      {FindingsPath, `{"run_id":"r1","kind":"impact","text":"x"}}`, "body"},
		"trailing bracket":    {FindingsPath, `{"run_id":"r1","kind":"impact","text":"x"}]`, "body"},
	} {
		if fr, ok := c.body.(FindingRequest); ok {
			fr.RunID = "r1"
			c.body = fr
		}
		r := f.post(t, c.path, llmTok, "", c.body)
		if r.code != http.StatusBadRequest || decodeAs[errorBody](t, r).Field != c.field {
			t.Errorf("%s: %d %s, want 400 field %s", name, r.code, r.body, c.field)
		}
	}
	if r := f.do(t, http.MethodPost, strings.Replace(FindingsPath, "{ref}", ref, 1), llmTok, nil); r.code != http.StatusUnsupportedMediaType {
		t.Fatalf("no content type: %d", r.code)
	}
	big := `{"kind":"impact","text":"` + strings.Repeat("x", maxInvestigationBody) + `"}`
	if r := f.post(t, FindingsPath, llmTok, "", big); r.code != http.StatusBadRequest {
		t.Fatalf("oversized body: %d", r.code)
	}
	if r := f.doAs(t, http.MethodPost, "/api/v1/incidents/inc-nope/findings", llmTok, "", FindingRequest{Kind: "impact", Text: "x"}); r.code != http.StatusNotFound {
		t.Fatalf("bad ref: %d", r.code)
	}
	if r := f.doAs(t, http.MethodPost, "/api/v1/incidents/"+otherRef+"/findings", llmTok, "", FindingRequest{RunID: "r1", Kind: "impact", Text: "x"}); r.code != http.StatusNotFound {
		t.Fatalf("unknown incident: %d", r.code)
	}
	if len(f.store.inv.findings) != 0 || len(f.store.inv.recs) != 0 {
		t.Fatalf("invalid writes stored: %+v %+v", f.store.inv.findings, f.store.inv.recs)
	}
}

func TestInvestigationStoreFailure(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	f.store.err = errors.New("db down")
	if r := f.post(t, FindingsPath, humanTok, "", FindingRequest{Kind: "impact", Text: "x"}); r.code != http.StatusServiceUnavailable {
		t.Fatalf("store down: %d %s", r.code, r.body)
	}
	if invCount(f, endpointFinding, OutcomeError) != 1 {
		t.Fatal("error not counted")
	}
}

func TestInvestigationDelegateNeedsVerifiedUser(t *testing.T) {
	f, is := delegateFixture(t, incident.TriageInvestigating)
	forged := oidctest.SignWith(t, oidctest.NewKey(t), is.KeyID(), is.Claims("mallory", oidctest.UserGroup))
	writes := []struct {
		path string
		body any
	}{
		{RunsPath, RunRequest{RunID: "r1", Status: incident.RunRunning}},
		{FindingsPath, FindingRequest{Kind: "impact", Text: "x"}},
		{RecommendationsPath, RecommendationRequest{RunID: "r1", State: incident.TriageWontFix, Rationale: "x", Confidence: "low"}},
	}
	for name, c := range map[string]struct {
		user string
		code int
	}{
		"no user token":     {"", http.StatusForbidden},
		"forged user token": {forged, http.StatusUnauthorized},
		"outside user grp":  {is.Token(t, "eve", oidctest.ApproverGroup), http.StatusForbidden},
		"named as llm":      {is.Token(t, "investigator", oidctest.UserGroup), http.StatusForbidden},
	} {
		for _, w := range writes {
			if r := f.post(t, w.path, wikiTok, c.user, w.body); r.code != c.code {
				t.Errorf("%s %s: %d %s, want %d", name, w.path, r.code, r.body, c.code)
			}
		}
	}
	if len(f.store.inv.runs) != 0 || len(f.store.inv.findings) != 0 || len(f.store.inv.notes) != 0 {
		t.Fatal("refused delegate writes were stored")
	}
	if invCount(f, endpointFinding, OutcomeForbidden) != 3 || invCount(f, endpointFinding, OutcomeUnauthorized) != 1 ||
		testutil.ToFloat64(f.metrics.requests.WithLabelValues(OutcomeForbidden)) != 0 {
		t.Fatal("delegate refusals counted under the wrong metric")
	}
	carl := is.Token(t, "carl", oidctest.UserGroup)
	for _, w := range writes {
		if r := f.post(t, w.path, wikiTok, carl, w.body); r.code != http.StatusOK && r.code != http.StatusCreated {
			t.Fatalf("carl via wiki %s: %d %s", w.path, r.code, r.body)
		}
	}
	_, d := f.detail(t, llmTok)
	if len(d.Findings) != 1 || d.Findings[0].Actor != "carl" || d.Findings[0].ActorClass != "human" || d.Findings[0].Via != "wiki" ||
		len(d.Recommendations) != 1 || d.Recommendations[0].Via != "wiki" || d.Incident.TriageState != incident.TriageInvestigating {
		t.Fatalf("delegated detail: %+v %+v %s", d.Findings, d.Recommendations, d.Incident.TriageState)
	}
	dana := is.Token(t, "dana", oidctest.UserGroup)
	if r := f.post(t, RunsPath, wikiTok, dana, RunRequest{RunID: "r1", Status: incident.RunSucceeded}); r.code != http.StatusForbidden {
		t.Fatalf("another person finishing carl's run: %d %s", r.code, r.body)
	}
}

func TestLLMFindingNeedsRun(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	r := f.post(t, FindingsPath, llmTok, "", FindingRequest{Kind: "impact", Text: "x"})
	if r.code != http.StatusBadRequest || decodeAs[errorBody](t, r).Field != "run_id" {
		t.Fatalf("llm finding without run: %d %s", r.code, r.body)
	}
	if len(f.store.inv.findings) != 0 || len(f.store.inv.notes) != 0 {
		t.Fatal("run-less llm finding was stored")
	}
}

func TestRepeatedFindingIsIdempotent(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	if r := f.post(t, RunsPath, llmTok, "", RunRequest{RunID: "r1", Status: incident.RunRunning}); r.code != http.StatusOK {
		t.Fatalf("run: %d %s", r.code, r.body)
	}
	body := FindingRequest{RunID: "r1", Kind: "cause", Text: "disk full"}
	first := f.post(t, FindingsPath, llmTok, "", body)
	again := f.post(t, FindingsPath, llmTok, "", body)
	if first.code != http.StatusCreated || again.code != http.StatusOK {
		t.Fatalf("first %d, repeat %d %s", first.code, again.code, again.body)
	}
	if !reflect.DeepEqual(decodeAs[FindingResponse](t, again).Finding, decodeAs[FindingResponse](t, first).Finding) {
		t.Fatalf("repeat returned %s, want %s", again.body, first.body)
	}
	if len(f.store.inv.findings) != 1 || len(f.store.inv.notes) != 2 {
		t.Fatalf("repeat wrote: findings %d notes %v", len(f.store.inv.findings), f.store.inv.notes)
	}
	if invCount(f, endpointFinding, OutcomeCreated) != 1 || invCount(f, endpointFinding, OutcomeUnchanged) != 1 {
		t.Fatal("repeat not counted as unchanged")
	}
}

func TestFindingWithOtherEvidenceIsNew(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	if r := f.post(t, RunsPath, llmTok, "", RunRequest{RunID: "r1", Status: incident.RunRunning}); r.code != http.StatusOK {
		t.Fatalf("run: %d %s", r.code, r.body)
	}
	body := FindingRequest{RunID: "r1", Kind: "cause", Text: "disk full", Evidence: []incident.Evidence{{Type: "logs", Ref: "q1"}}}
	first := f.post(t, FindingsPath, llmTok, "", body)
	body.Evidence = []incident.Evidence{{Type: "logs", Ref: "q2"}}
	second := f.post(t, FindingsPath, llmTok, "", body)
	if first.code != http.StatusCreated || second.code != http.StatusCreated {
		t.Fatalf("first %d, other evidence %d %s", first.code, second.code, second.body)
	}
	if got := decodeAs[FindingResponse](t, second).Finding.Evidence; !reflect.DeepEqual(got, body.Evidence) {
		t.Fatalf("other evidence returned %v, want %v", got, body.Evidence)
	}
	if len(f.store.inv.findings) != 2 || invCount(f, endpointFinding, OutcomeCreated) != 2 {
		t.Fatalf("other evidence not stored: findings %d", len(f.store.inv.findings))
	}
}

func TestPersonFailsAbandonedRun(t *testing.T) {
	f := newFixture(t, incident.TriageInvestigating)
	if r := f.post(t, RunsPath, llmTok, "", RunRequest{RunID: "r1", Status: incident.RunRunning}); r.code != http.StatusOK {
		t.Fatalf("run: %d %s", r.code, r.body)
	}
	if r := f.post(t, RunsPath, humanTok, "", RunRequest{RunID: "r1", Status: incident.RunFailed}); r.code != http.StatusBadRequest || decodeAs[errorBody](t, r).Field != "error" {
		t.Fatalf("fail without error: %d %s", r.code, r.body)
	}
	r := f.post(t, RunsPath, humanTok, "", RunRequest{RunID: "r1", Status: incident.RunFailed, Error: "investigator pod gone"})
	if r.code != http.StatusOK {
		t.Fatalf("person fails llm run: %d %s", r.code, r.body)
	}
	got := decodeAs[RunResponse](t, r)
	if !got.Changed || got.Run.Status != incident.RunFailed || got.Run.Actor != "investigator" || got.Run.Error != "investigator pod gone" {
		t.Fatalf("run = %+v", got)
	}
	if n := f.store.inv.notes[len(f.store.inv.notes)-1]; n.class != "human" {
		t.Fatalf("fail note = %+v", n)
	}
	if r := f.post(t, FindingsPath, llmTok, "", FindingRequest{RunID: "r1", Kind: "impact", Text: "late"}); r.code != http.StatusConflict {
		t.Fatalf("finding under failed run: %d %s", r.code, r.body)
	}
}
