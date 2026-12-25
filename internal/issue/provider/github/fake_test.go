package github

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func appKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

// clock is a settable time shared by the fake store and fake GitHub.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeIssue struct {
	Number    int
	Title     string
	Body      string
	Labels    []string
	CreatedAt time.Time
	PR        bool
	// ClosedBy and ClosedByType, when set, close the issue; Gone answers its reads with 410 and GoneMessage, else the deleted message.
	ClosedBy     string
	ClosedByType string
	StateReason  string
	ClosedAt     time.Time
	Gone         bool
	GoneMessage  string
}

// fakeResponse overrides one request; created means the create still happened, as when GitHub fails after writing.
type fakeResponse struct {
	status  int
	header  map[string]string
	body    string
	created bool
}

// fakeGitHub implements the App token, create issue and list issues endpoints, checking auth like GitHub does.
type fakeGitHub struct {
	t     *testing.T
	srv   *httptest.Server
	clock *clock
	appID string
	key   *rsa.PublicKey

	mu         sync.Mutex
	issues     map[string][]*fakeIssue
	tokens     map[string]bool
	tokenCalls int
	tokenPerms []map[string]string
	creates    int
	lists      int
	gets       int
	appCalls   int
	slug       string
	getHook    func(n int) *fakeResponse
	createHook func(n int) *fakeResponse
	listHook   func(n int) *fakeResponse
	tokenHook  func(n int) *fakeResponse
	appHook    func(n int) *fakeResponse
}

func newFakeGitHub(t *testing.T, c *clock) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{t: t, clock: c, appID: "12345", key: &appKey(t).PublicKey, issues: map[string][]*fakeIssue{}, tokens: map[string]bool{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: f, ReadHeaderTimeout: 5 * time.Second}}
	f.srv.Start()
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeGitHub) client(t *testing.T, sleeps *[]time.Duration) *Client {
	t.Helper()
	c, err := NewClient(ClientOptions{
		BaseURL: f.srv.URL, AppID: f.appID, InstallationID: 99, Key: appKey(t), Timeout: 5 * time.Second,
		Now: f.clock.Now,
		Sleep: func(_ context.Context, d time.Duration) error {
			if sleeps != nil {
				f.mu.Lock()
				*sleeps = append(*sleeps, d)
				f.mu.Unlock()
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (f *fakeGitHub) all(repo string) []*fakeIssue {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*fakeIssue(nil), f.issues[repo]...)
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Accept") != "application/vnd.github+json" || r.Header.Get("X-GitHub-Api-Version") != apiVersion {
		http.Error(w, "missing api headers", http.StatusBadRequest)
		return
	}
	bearer, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		http.Error(w, "no bearer", http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/app/installations/99/access_tokens":
		f.serveToken(w, r, bearer)
	case r.Method == http.MethodGet && r.URL.Path == "/app":
		f.serveApp(w, bearer)
	case r.Method == http.MethodGet && issuePathRE.MatchString(r.URL.Path):
		if !f.knownToken(w, bearer) {
			return
		}
		m := issuePathRE.FindStringSubmatch(r.URL.Path)
		num, _ := strconv.Atoi(m[2])
		f.serveGet(w, m[1], num)
	case strings.HasPrefix(r.URL.Path, "/repos/") && strings.HasSuffix(r.URL.Path, "/issues"):
		f.mu.Lock()
		known := f.tokens[bearer]
		f.mu.Unlock()
		if !known {
			http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
			return
		}
		repo := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/repos/"), "/issues")
		if r.Method == http.MethodPost {
			f.serveCreate(w, r, repo)
		} else {
			f.serveList(w, r, repo)
		}
	default:
		http.NotFound(w, r)
	}
}

var issuePathRE = regexp.MustCompile(`^/repos/([^/]+/[^/]+)/issues/([0-9]+)$`)

func (f *fakeGitHub) knownToken(w http.ResponseWriter, bearer string) bool {
	f.mu.Lock()
	known := f.tokens[bearer]
	f.mu.Unlock()
	if !known {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
	}
	return known
}

func (f *fakeGitHub) serveApp(w http.ResponseWriter, jwt string) {
	if err := f.verifyJWT(jwt); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	f.mu.Lock()
	f.appCalls++
	n, slug, hook := f.appCalls, f.slug, f.appHook
	f.mu.Unlock()
	if hook != nil && f.override(w, hook(n)) {
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"id": 12345, "slug": slug})
}

func (f *fakeGitHub) serveGet(w http.ResponseWriter, repo string, num int) {
	f.mu.Lock()
	f.gets++
	n, hook := f.gets, f.getHook
	var is *fakeIssue
	if num >= 1 && num <= len(f.issues[repo]) {
		c := *f.issues[repo][num-1]
		is = &c
	}
	f.mu.Unlock()
	if hook != nil && f.override(w, hook(n)) {
		return
	}
	switch {
	case is == nil:
		http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
		return
	case is.Gone:
		msg := is.GoneMessage
		if msg == "" {
			msg = "This issue was deleted"
		}
		b, _ := json.Marshal(map[string]string{"message": msg})
		http.Error(w, string(b), http.StatusGone)
		return
	}
	out := map[string]any{"number": is.Number, "state": "open", "state_reason": nil, "closed_at": nil, "closed_by": nil}
	if is.ClosedBy != "" {
		out["state"] = "closed"
		out["state_reason"] = is.StateReason
		out["closed_at"] = is.ClosedAt.Format(time.RFC3339)
		out["closed_by"] = map[string]any{"login": is.ClosedBy, "type": is.ClosedByType}
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeGitHub) verifyJWT(tok string) error {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return fmt.Errorf("jwt has %d parts", len(parts))
	}
	var hdr map[string]string
	var claims struct {
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
		Iss string `json:"iss"`
	}
	for i, dst := range []any{&hdr, &claims} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, dst); err != nil {
			return err
		}
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(f.key, crypto.SHA256, sum[:], sig); err != nil {
		return err
	}
	now := f.clock.Now().Unix()
	switch {
	case hdr["alg"] != "RS256":
		return fmt.Errorf("alg %q", hdr["alg"])
	case claims.Iss != f.appID:
		return fmt.Errorf("iss %q", claims.Iss)
	case claims.Iat > now || claims.Exp <= now || claims.Exp-claims.Iat > 600:
		return fmt.Errorf("bad iat/exp %d/%d at %d", claims.Iat, claims.Exp, now)
	}
	return nil
}

func (f *fakeGitHub) override(w http.ResponseWriter, resp *fakeResponse) bool {
	if resp == nil {
		return false
	}
	for k, v := range resp.header {
		w.Header().Set(k, v)
	}
	w.WriteHeader(resp.status)
	_, _ = io.WriteString(w, resp.body)
	return true
}

func (f *fakeGitHub) serveToken(w http.ResponseWriter, r *http.Request, jwt string) {
	if err := f.verifyJWT(jwt); err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	var body struct {
		Permissions map[string]string `json:"permissions"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	f.mu.Lock()
	f.tokenCalls++
	n := f.tokenCalls
	f.tokenPerms = append(f.tokenPerms, body.Permissions)
	hook := f.tokenHook
	f.mu.Unlock()
	if hook != nil && f.override(w, hook(n)) {
		return
	}
	tok := "ghs_fake_" + strconv.Itoa(n)
	f.mu.Lock()
	f.tokens[tok] = true
	f.mu.Unlock()
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"token": tok, "expires_at": f.clock.Now().Add(time.Hour).Format(time.RFC3339)})
}

func (f *fakeGitHub) serveCreate(w http.ResponseWriter, r *http.Request, repo string) {
	var in NewIssue
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Title == "" {
		http.Error(w, "bad body", http.StatusUnprocessableEntity)
		return
	}
	f.mu.Lock()
	f.creates++
	n := f.creates
	hook := f.createHook
	f.mu.Unlock()
	var resp *fakeResponse
	if hook != nil {
		resp = hook(n)
	}
	if resp != nil && !resp.created {
		f.override(w, resp)
		return
	}
	f.mu.Lock()
	num := len(f.issues[repo]) + 1
	f.issues[repo] = append(f.issues[repo], &fakeIssue{Number: num, Title: in.Title, Body: in.Body, Labels: in.Labels, CreatedAt: f.clock.Now()})
	f.mu.Unlock()
	if f.override(w, resp) {
		return
	}
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"number": num, "html_url": "https://example.invalid/" + strconv.Itoa(num)})
}

func (f *fakeGitHub) serveList(w http.ResponseWriter, r *http.Request, repo string) {
	q := r.URL.Query()
	if q.Get("state") != "all" || q.Get("sort") != "created" || q.Get("direction") != "desc" {
		http.Error(w, "writer must list all issues newest first", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.lists++
	n := f.lists
	hook := f.listHook
	f.mu.Unlock()
	if hook != nil && f.override(w, hook(n)) {
		return
	}
	since, err := time.Parse(time.RFC3339, q.Get("since"))
	if err != nil {
		http.Error(w, "bad since", http.StatusUnprocessableEntity)
		return
	}
	per, _ := strconv.Atoi(q.Get("per_page"))
	page, _ := strconv.Atoi(q.Get("page"))
	if per < 1 || per > 100 || page < 1 {
		http.Error(w, "bad paging", http.StatusUnprocessableEntity)
		return
	}
	var matched []*fakeIssue
	for _, is := range f.all(repo) {
		if !is.CreatedAt.Before(since) {
			matched = append(matched, is)
		}
	}
	sort.SliceStable(matched, func(i, j int) bool { return matched[i].Number > matched[j].Number })
	start := min((page-1)*per, len(matched))
	end := min(start+per, len(matched))
	out := []map[string]any{}
	for _, is := range matched[start:end] {
		m := map[string]any{"number": is.Number, "body": is.Body, "created_at": is.CreatedAt.Format(time.RFC3339)}
		if is.PR {
			m["pull_request"] = map[string]any{"url": "x"}
		}
		out = append(out, m)
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (f *fakeGitHub) count(p *int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return *p
}

func (f *fakeGitHub) perms() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]string(nil), f.tokenPerms...)
}
