package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"k8s.io/client-go/rest"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/config"
	"github.com/IUCLabs/autosre/internal/issue"
	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/leader"
	"github.com/IUCLabs/autosre/internal/oidc/oidctest"
	"github.com/IUCLabs/autosre/internal/pgfake"
	"github.com/IUCLabs/autosre/internal/server"
)

func runArgs(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunNoArgsPrintsUsage(t *testing.T) {
	code, _, stderr := runArgs(t)
	if code != 2 || !strings.Contains(stderr, "usage:") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestRunUnknownCommand(t *testing.T) {
	code, _, stderr := runArgs(t, "frobnicate")
	if code != 2 || !strings.Contains(stderr, `unknown command "frobnicate"`) {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestRunVersion(t *testing.T) {
	code, stdout, _ := runArgs(t, "version")
	if code != 0 || strings.TrimSpace(stdout) != version {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}

func TestServeHelpExitsZero(t *testing.T) {
	code, _, stderr := runArgs(t, "serve", "-h")
	if code != 0 || !strings.Contains(stderr, "-config") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestServeFailsOnInvalidConfigBeforeTouchingDatabase(t *testing.T) {
	t.Setenv("AUTOSRE_CONFIG", "")
	t.Setenv("AUTOSRE_LOG_FORMAT", "xml")
	code, _, stderr := runArgs(t, "serve")
	if code != 1 || !strings.Contains(stderr, "log_format") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestServeRequiresDatabaseSettings(t *testing.T) {
	for _, k := range []string{"AUTOSRE_CONFIG", "AUTOSRE_DATABASE_URL", "DATABASE_URL", "AUTOSRE_DBUSER", "PGUSER", "AUTOSRE_DBNAME", "PGDATABASE"} {
		t.Setenv(k, "")
	}
	t.Setenv("AUTOSRE_LOG_LEVEL", "error")
	code, _, stderr := runArgs(t, "serve")
	if code != 1 || !strings.Contains(stderr, "database config") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func apiStatus(srv *server.Server) int {
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/issues/iss-0000000000000001", nil))
	return rec.Code
}

func tokensFor(t *testing.T, cfg config.Config) *auth.Tokens {
	t.Helper()
	tok, err := auth.NewTokens(cfg.APITokens())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestNewIncidentAPI(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	get := func(srv *server.Server) int {
		codes := map[int]bool{}
		for _, p := range []string{"/api/v1/incidents", "/api/v1/incidents/inc-00000000000000aa"} {
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
			codes[rec.Code] = true
		}
		if len(codes) != 1 {
			t.Fatalf("list and detail mounted differently: %v", codes)
		}
		for c := range codes {
			return c
		}
		return 0
	}
	srv := server.New(server.Options{Log: log})
	if err := newIncidentAPI(config.Default(), tokensFor(t, config.Default()), &pgfake.DB{}, nil, nil, srv, log); err != nil {
		t.Fatal(err)
	}
	if code := get(srv); code != http.StatusNotFound {
		t.Fatalf("incident api mounted with no tokens: %d", code)
	}
	cfg := config.Default()
	cfg.APIActors = []config.APIActor{{Name: "ben", Class: "human", Approver: true}}
	cfg.APIActorTokens = map[string]string{"ben": "0123456789abcdef-ben"}
	srv = server.New(server.Options{Log: log})
	if err := newIncidentAPI(cfg, tokensFor(t, cfg), &pgfake.DB{}, nil, nil, srv, log); err != nil {
		t.Fatal(err)
	}
	if code := get(srv); code != http.StatusUnauthorized {
		t.Fatalf("incident api not mounted with a token: %d", code)
	}
}

func TestNewIssues(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	build := func(cfg config.Config, tokens *auth.Tokens, db issue.Beginner, srv *server.Server, log *slog.Logger) (*issue.Writer, *provider.Registry, error) {
		reg, targets, err := newTargets(cfg)
		if err != nil {
			return nil, nil, err
		}
		w, err := newIssues(cfg, tokens, db, reg, targets, nil, srv, log)
		return w, reg, err
	}
	newSrv := func() *server.Server { return server.New(server.Options{Log: log}) }
	cfg := config.Default()
	cfg.APIToken = "0123456789abcdef-api"
	srv := newSrv()
	if w, reg, err := build(cfg, tokensFor(t, cfg), &pgfake.DB{}, srv, log); w != nil || reg != nil || err != nil {
		t.Fatalf("disabled writer built: %v %v %v", w, reg, err)
	}
	if code := apiStatus(srv); code != http.StatusNotFound {
		t.Fatalf("api mounted with no provider: %d", code)
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GitHubAppID, cfg.GitHubInstallationID = "123", 9
	cfg.GitHubPrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	srv = newSrv()
	if w, reg, err := build(cfg, tokensFor(t, cfg), &pgfake.DB{}, srv, log); w == nil || reg == nil || err != nil {
		t.Fatalf("env key: %v", err)
	} else if p, ok := reg.Get("github"); !ok {
		t.Fatal("github provider not registered")
	} else if _, ok := p.(provider.StatusReader); !ok {
		t.Fatal("github provider cannot be polled")
	}
	if code := apiStatus(srv); code != http.StatusUnauthorized {
		t.Fatalf("api not mounted with a token: %d", code)
	}
	cfg.APIToken = ""
	srv = newSrv()
	if w, _, err := build(cfg, tokensFor(t, cfg), &pgfake.DB{}, srv, log); w == nil || err != nil {
		t.Fatalf("writer without api token: %v", err)
	}
	if code := apiStatus(srv); code != http.StatusNotFound {
		t.Fatalf("api mounted without a token: %d", code)
	}
	cfg.APIToken = "0123456789abcdef-api"
	cfg.IssueAllowedRepos = map[string][]string{"github": {"not-a-repo"}}
	if _, _, err := build(cfg, tokensFor(t, cfg), &pgfake.DB{}, newSrv(), log); err == nil {
		t.Fatal("invalid github target accepted")
	}
	cfg.IssueAllowedRepos = nil
	cfg.GitHubPrivateKey = ""
	cfg.GitHubPrivateKeyFile = filepath.Join(t.TempDir(), "absent.pem")
	if _, _, err := build(cfg, tokensFor(t, cfg), &pgfake.DB{}, newSrv(), log); err == nil {
		t.Fatal("missing key file accepted")
	}
	p := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(p, []byte("MIIsecretmaterial"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.GitHubPrivateKeyFile = p
	if _, _, err := build(cfg, tokensFor(t, cfg), &pgfake.DB{}, newSrv(), log); err == nil || strings.Contains(err.Error(), "MIIsecret") {
		t.Fatalf("bad key: %v", err)
	}
}

// API reads always leave connections for the processor, triage and the writer.
func TestReadSlotsStayBelowThePool(t *testing.T) {
	for pool, want := range map[int32]int{1: 1, 2: 1, 4: 2, 5: 2, 16: 8} {
		if got := readSlots(pool); got != want || (pool > 1 && got >= int(pool)) {
			t.Errorf("pool %d: %d read slots, want %d", pool, got, want)
		}
	}
}

func TestNewTokensWiresUserVerifier(t *testing.T) {
	is := oidctest.New(t)
	cfg := config.Default()
	cfg.APIActors = []config.APIActor{{Name: "wiki", Class: "delegate"}, {Name: "ben", Class: "human", Approver: true}}
	cfg.APIActorTokens = map[string]string{"wiki": "0123456789abcdef-wiki"}
	cfg.OIDCIssuerURL, cfg.OIDCAudience, cfg.OIDCUserGroup, cfg.OIDCApproverGroup = is.URL, oidctest.Audience, oidctest.UserGroup, oidctest.ApproverGroup
	tok, err := newTokens(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.Header.Set("Authorization", "Bearer 0123456789abcdef-wiki")
	r.Header.Set(auth.UserTokenHeader, is.Token(t, "alice", oidctest.UserGroup, oidctest.ApproverGroup))
	if a, err := tok.ForWrite(r); err != nil || a != (auth.Actor{Name: "alice", Class: auth.ClassHuman, Approver: true, Via: "wiki", Subject: "sub-alice"}) {
		t.Fatalf("got %+v %v", a, err)
	}
	for _, name := range []string{"ben", config.LegacyAPIActor} {
		r.Header.Set(auth.UserTokenHeader, is.Token(t, name, oidctest.UserGroup, oidctest.ApproverGroup))
		if a, err := tok.ForWrite(r); !errors.Is(err, auth.ErrForbidden) {
			t.Fatalf("user named %s: got %+v %v, want forbidden", name, a, err)
		}
	}
	cfg.OIDCCAFile = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(cfg.OIDCCAFile, []byte("not pem"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newTokens(cfg); err == nil {
		t.Fatal("accepted a CA file with no certificate")
	}
}

func TestWikiRequiresItsSettings(t *testing.T) {
	t.Setenv("AUTOSRE_CONFIG", "")
	t.Setenv("AUTOSRE_WIKI_API_URL", "")
	code, _, stderr := runArgs(t, "wiki")
	if code != 1 || !strings.Contains(stderr, "wiki_api_url") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	p := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(p, []byte("short-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTOSRE_WIKI_API_URL", "http://127.0.0.1:1")
	t.Setenv("AUTOSRE_WIKI_API_TOKEN_FILE", p)
	t.Setenv("AUTOSRE_WIKI_CSRF_KEY_FILE", "")
	code, _, stderr = runArgs(t, "wiki")
	if code != 1 || !strings.Contains(stderr, "wiki_csrf_key_file") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	key := filepath.Join(t.TempDir(), "csrf")
	if err := os.WriteFile(key, []byte("short-csrf-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AUTOSRE_WIKI_CSRF_KEY_FILE", key)
	code, _, stderr = runArgs(t, "wiki")
	if code != 1 || !strings.Contains(stderr, "wiki_api_token_file") || strings.Contains(stderr, "short-secret") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if err := os.WriteFile(p, []byte("0123456789abcdef-wiki"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runArgs(t, "wiki")
	if code != 1 || !strings.Contains(stderr, "wiki_csrf_key_file") || strings.Contains(stderr, "short-csrf-secret") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	if code, _, stderr := runArgs(t, "wiki", "-h"); code != 0 || !strings.Contains(stderr, "-config") {
		t.Fatalf("help: code=%d stderr=%q", code, stderr)
	}
}

func TestNewWikiServesProbesAndPages(t *testing.T) {
	var seen http.Header
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
		_, _ = io.WriteString(w, `{"incidents":[]}`)
	}))
	defer api.Close()
	cfg := config.Default()
	cfg.WikiAPIURL = api.URL
	srv, err := newWiki(cfg, "0123456789abcdef-wiki", []byte("0123456789abcdef0123456789abcdef"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	for path, want := range map[string]int{"/healthz": http.StatusOK, "/readyz": http.StatusOK, "/metrics": http.StatusOK, "/incidents": http.StatusUnauthorized} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want {
			t.Fatalf("%s: %d, want %d", path, w.Code, want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/incidents", nil)
	r.Header.Set("Authorization", "Bearer user.id.token")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK || seen.Get("Authorization") != "Bearer 0123456789abcdef-wiki" || seen.Get(auth.UserTokenHeader) != "user.id.token" {
		t.Fatalf("code %d, api saw %v", w.Code, seen)
	}
}

func TestNewElectorModes(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	outside := func() (*rest.Config, error) { return nil, rest.ErrNotInCluster }
	inCluster := func() (*rest.Config, error) { return &rest.Config{Host: "https://10.0.0.1:443"}, nil }
	cfg := config.Default()

	e, err := newElector(cfg, prometheus.NewRegistry(), log, outside)
	if err != nil || e.Enabled() {
		t.Fatalf("auto outside a cluster: enabled=%v err=%v", e != nil && e.Enabled(), err)
	}

	noToken := func() (*rest.Config, error) {
		return nil, &fs.PathError{Op: "open", Path: "token", Err: fs.ErrPermission}
	}
	if _, err := newElector(cfg, prometheus.NewRegistry(), log, noToken); err == nil {
		t.Fatal("auto with an unreadable service account token: want error")
	}

	cfg.LeaderElection = leader.ModeEnabled
	if _, err := newElector(cfg, prometheus.NewRegistry(), log, outside); err == nil {
		t.Fatal("enabled outside a cluster: want error")
	}

	cfg.LeaderElectionNamespace = "autosre"
	cfg.PodName = "autosre-0"
	e, err = newElector(cfg, prometheus.NewRegistry(), log, inCluster)
	if err != nil || !e.Enabled() {
		t.Fatalf("enabled in cluster: err=%v", err)
	}

	cfg.LeaderElection = leader.ModeDisabled
	e, err = newElector(cfg, prometheus.NewRegistry(), log, inCluster)
	if err != nil || e.Enabled() {
		t.Fatalf("disabled: err=%v", err)
	}
}

func TestAgentArgs(t *testing.T) {
	if code, _, stderr := runArgs(t, "agent", "--help"); code != 0 || !strings.Contains(stderr, "agent investigate") {
		t.Fatalf("help: code=%d stderr=%q", code, stderr)
	}
	for _, args := range [][]string{{"agent"}, {"agent", "summarise"}} {
		if code, _, stderr := runArgs(t, args...); code != 1 || !strings.Contains(stderr, "needs a task") {
			t.Fatalf("%v: code=%d stderr=%q", args, code, stderr)
		}
	}
	if code, _, stderr := runArgs(t, "agent", "investigate", "extra"); code != 1 || !strings.Contains(stderr, "takes no arguments") {
		t.Fatalf("positional: code=%d stderr=%q", code, stderr)
	}
}

func TestAgentInvestigateRequiresAPISettings(t *testing.T) {
	t.Setenv("AUTOSRE_TOKEN", "")
	t.Setenv("AUTOSRE_API_URL", "")
	code, _, stderr := runArgs(t, "agent", "investigate", "--run-id", "inv-1", "--incident", "inc-0000000000000001")
	if code != 1 || !strings.Contains(stderr, "AUTOSRE_API_URL") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
	t.Setenv("AUTOSRE_API_URL", "https://autosre.example")
	code, _, stderr = runArgs(t, "agent", "investigate", "--run-id", "inv-1", "--incident", "inc-0000000000000001")
	if code != 1 || !strings.Contains(stderr, "token is empty") {
		t.Fatalf("no token: code=%d stderr=%q", code, stderr)
	}
}

func TestAgentInvestigateRefusesBadLLMConfig(t *testing.T) {
	t.Setenv("AUTOSRE_LLM_COMMAND", `["sh","-c","true"]`)
	code, _, stderr := runArgs(t, "agent", "investigate")
	if code != 1 || !strings.Contains(stderr, "llm_command") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestNewLLMUsesConfig(t *testing.T) {
	cfg := config.Default()
	cfg.LLMModel = "sonnet"
	cfg.LLMMaxTurns = 3
	e := newLLM(cfg)
	if e.Model != "sonnet" || e.MaxTurns != 3 || e.Tools != "default" || e.Timeout != cfg.LLMTimeout || e.MaxBudgetUSD != cfg.LLMMaxBudgetUSD || e.Env != nil {
		t.Fatalf("%+v", e)
	}
	if e := newLLM(config.Default()); e.MaxTurns != 0 || e.MaxBudgetUSD != 0 || e.Timeout != config.Default().LLMTimeout {
		t.Fatalf("default caps: %+v", e)
	}
}

// clearAutosreEnv unsets every AUTOSRE_* variable for the test, restoring them afterwards.
func clearAutosreEnv(t *testing.T) {
	t.Helper()
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, config.EnvPrefix) {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
	}
}

func TestAgentInvestigateStartsWithContractEnvOnly(t *testing.T) {
	const ref, runID, token = "inc-00000000000000a1", "inv-1", "0123456789abcdef-llm"
	var gets int
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token || r.Method != http.MethodGet || r.URL.Path != "/api/v1/incidents/"+ref {
			http.Error(w, `{"error":"unexpected"}`, http.StatusTeapot)
			return
		}
		gets++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"incident":{"ref":"`+ref+`"},"runs":[{"run_id":"`+runID+`","status":"succeeded"}]}`)
	}))
	defer api.Close()

	clearAutosreEnv(t)
	for k, v := range map[string]string{
		"RUN_ID": runID, "INCIDENT_REF": ref, "API_URL": api.URL, "TOKEN": token,
		"LLM_MODEL": "sonnet", "LLM_MAX_TURNS": "3", "LLM_TIMEOUT": "1m", "LLM_MAX_BUDGET_USD": "0.5",
		"LLM_COMMAND": `["claude","-p","--output-format","json"]`,
	} {
		t.Setenv(config.EnvPrefix+k, v)
	}
	if code, _, stderr := runArgs(t, "agent", "investigate"); code != 0 || gets != 1 {
		t.Fatalf("code=%d gets=%d stderr=%q", code, gets, stderr)
	}

	serveCfg := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(serveCfg, []byte("api_actors:\n  - name: investigator\n    class: llm\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvPrefix+"CONFIG", serveCfg)
	if code, _, stderr := runArgs(t, "agent", "investigate"); code != 1 || !strings.Contains(stderr, config.APITokenEnv("investigator")) {
		t.Fatalf("serve config: code=%d stderr=%q", code, stderr)
	}
}

func TestNewAgentJobs(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	outside := func() (*rest.Config, error) { return nil, rest.ErrNotInCluster }
	inCluster := func() (*rest.Config, error) { return &rest.Config{Host: "https://10.0.0.1:443"}, nil }
	nsFile := func(string) ([]byte, error) { return []byte("autosre\n"), nil }
	noNS := func(string) ([]byte, error) { return nil, fs.ErrNotExist }
	db := &pgfake.DB{}

	cfg := config.Default()
	if c, err := newAgentJobs(cfg, db, prometheus.NewRegistry(), log, outside, noNS); c != nil || err != nil {
		t.Fatalf("disabled: %v %v", c, err)
	}
	cfg.AgentImage, cfg.CCProxyImage = "example.org/autosre:v1", "ghcr.io/iuclabs/ccproxy:v0.1.0"
	if _, err := newAgentJobs(cfg, db, prometheus.NewRegistry(), log, outside, nsFile); err == nil {
		t.Fatal("enabled outside a cluster: want error")
	}
	if _, err := newAgentJobs(cfg, db, prometheus.NewRegistry(), log, inCluster, noNS); err == nil {
		t.Fatal("enabled without a namespace: want error")
	}
	if c, err := newAgentJobs(cfg, db, prometheus.NewRegistry(), log, inCluster, nsFile); c == nil || err != nil {
		t.Fatalf("enabled in cluster: %v", err)
	}
}

func TestAgentKube(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if kube, reason := agentKube(context.Background(), config.Config{}, log, "", ""); kube || reason != "" {
		t.Fatalf("off: %v %q", kube, reason)
	}
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/auth/kube/login":
			_, _ = io.WriteString(w, `{"auth":{"client_token":"vt","lease_duration":600}}`)
		case "/v1/kubernetes/creds/readonly":
			_, _ = io.WriteString(w, `{"lease_duration":600,"data":{"service_account_token":"kube-token"}}`)
		default:
			http.Error(w, `{"errors":["no handler"]}`, http.StatusNotFound)
		}
	}))
	defer vault.Close()
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokenFile, []byte("jwt"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	t.Setenv("KUBECONFIG", "")
	t.Setenv("VAULT_ADDR", vault.URL)
	t.Setenv("VAULT_K8S_MOUNT", "kube")
	t.Setenv("VAULT_K8S_ROLE", "agent")
	cfg := config.Config{AgentKubeVaultPath: "kubernetes/creds/readonly", AgentKubeNamespace: "autosre", AgentKubeServer: "https://kubernetes.default.svc"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	kube, reason := agentKube(ctx, cfg, log, tokenFile, "/ca.crt")
	path := filepath.Join(dir, ".kube", "config")
	if !kube || reason != "" || os.Getenv("KUBECONFIG") != path {
		t.Fatalf("on: %v %q KUBECONFIG=%q", kube, reason, os.Getenv("KUBECONFIG"))
	}
	if b, err := os.ReadFile(path); err != nil || !strings.Contains(string(b), "kube-token") || !strings.Contains(string(b), "/ca.crt") {
		t.Fatalf("kubeconfig %s %v", b, err)
	}

	t.Setenv("KUBECONFIG", "")
	cfg.AgentKubeVaultPath = "kubernetes/creds/missing"
	if kube, reason := agentKube(ctx, cfg, log, tokenFile, "/ca.crt"); !kube || !strings.Contains(reason, "404") || os.Getenv("KUBECONFIG") != "" {
		t.Fatalf("failure: %v %q KUBECONFIG=%q", kube, reason, os.Getenv("KUBECONFIG"))
	}
}
