package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"testing"

	"github.com/IUCLabs/autosre/internal/issue"
)

func (m *memDB) List(_ context.Context, f issue.ListFilter) ([]issue.Summary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.filters = append(m.filters, f)
	if m.listErr != nil {
		return nil, m.listErr
	}
	if len(m.listed) > f.Limit {
		return m.listed[:f.Limit], nil
	}
	return m.listed, nil
}

func (f *fixture) list(query string) (reply, ListResponse) {
	f.t.Helper()
	r := f.do(http.MethodGet, CreatePath+query, testToken, "", nil)
	var lr ListResponse
	if r.code == http.StatusOK {
		if err := json.Unmarshal([]byte(r.raw), &lr); err != nil {
			f.t.Fatal(err)
		}
	}
	return r, lr
}

func TestListParsesFilters(t *testing.T) {
	f := newFixture(t)
	f.db.listed = []issue.Summary{{Ref: "iss-0000000000000002", State: "held", Title: "bug: b"}, {Ref: "iss-0000000000000001", State: "created", Title: "bug: a"}}
	r, lr := f.list("?state=held,created&state=pending&incident=inc-00000000000000aa&provider=github&closed=false&before=iss-0000000000000009&limit=2")
	if r.code != http.StatusOK {
		t.Fatalf("list: %d %s", r.code, r.raw)
	}
	closed := false
	want := issue.ListFilter{States: []string{"held", "created", "pending"}, IncidentRef: "inc-00000000000000aa", Provider: "github", Closed: &closed,
		Before: "iss-0000000000000009", Limit: 2}
	if got := f.db.filters[0]; !reflect.DeepEqual(got, want) {
		t.Fatalf("filter = %+v", got)
	}
	if len(lr.Issues) != 2 || lr.Next != "iss-0000000000000001" || lr.Issues[0].Title != "bug: b" {
		t.Fatalf("response = %+v", lr)
	}
	if _, lr = f.list(""); lr.Next != "" || f.db.filters[1].Limit != DefaultLimit {
		t.Fatalf("a short page has no next: %+v %+v", lr, f.db.filters[1])
	}
}

func TestListRejectsBadParameters(t *testing.T) {
	f := newFixture(t)
	for q, field := range map[string]string{
		"?status=held":                   "status",
		"?state=open":                    "state",
		"?incident=iss-0000000000000001": "incident",
		"?incident=a&incident=b":         "incident",
		"?provider=GitHub":               "provider",
		"?closed=maybe":                  "closed",
		"?before=inc-00000000000000aa":   "before",
		"?limit=0":                       "limit",
		"?limit=501":                     "limit",
	} {
		r, _ := f.list(q)
		var e errorBody
		_ = json.Unmarshal([]byte(r.raw), &e)
		if r.code != http.StatusBadRequest || len(e.Fields) != 1 || e.Fields[0].Field != field || e.Fields[0].Message == "" {
			t.Errorf("%s: %d %s", q, r.code, r.raw)
		}
	}
	if len(f.db.filters) != 0 {
		t.Fatalf("a refused list reached the store: %v", f.db.filters)
	}
}

func TestListErrors(t *testing.T) {
	f := newFixture(t)
	if r := f.do(http.MethodGet, CreatePath, "", "", nil); r.code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.code)
	}
	f.db.listErr = issue.ErrUnknownCursor
	if r, _ := f.list("?before=iss-0000000000000009"); r.code != http.StatusBadRequest {
		t.Fatalf("unknown cursor: %d %s", r.code, r.raw)
	}
	f.db.listErr = errors.New("db down")
	if r, _ := f.list(""); r.code != http.StatusServiceUnavailable || r.err.Error != "store failed" {
		t.Fatalf("store error: %d %s", r.code, r.raw)
	}
}
