package kubeaccess

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeVault struct {
	mu       sync.Mutex
	logins   int
	mints    int
	lastMint map[string]any
	failMint bool
	// loginLease is the Vault token's lifetime in seconds; 0 means 600.
	loginLease int
}

func (f *fakeVault) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/v1/auth/kubernetes/login":
			if r.Method != http.MethodPost || body["role"] != "agent" || body["jwt"] != "sa-jwt" {
				t.Errorf("login %s %v", r.Method, body)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			f.logins++
			lease := f.loginLease
			if lease == 0 {
				lease = 600
			}
			_, _ = fmt.Fprintf(w, `{"auth":{"client_token":"vt-%d","lease_duration":%d}}`, f.logins, lease)
		case "/v1/kubernetes/creds/readonly":
			if r.Header.Get("X-Vault-Token") != fmt.Sprintf("vt-%d", f.logins) {
				t.Errorf("mint with token %q after %d logins", r.Header.Get("X-Vault-Token"), f.logins)
			}
			if f.failMint {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"errors":["permission denied"]}`)
				return
			}
			f.mints++
			f.lastMint = body
			_, _ = fmt.Fprintf(w, `{"lease_duration":300,"data":{"service_account_token":"kube-%d","service_account_name":"x","service_account_namespace":"ns"}}`, f.mints)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
}

func startVault(t *testing.T, f *fakeVault) *httptest.Server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &httptest.Server{Listener: l, Config: &http.Server{Handler: f.handler(t)}}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func testConfig(t *testing.T, addr string) Config {
	t.Helper()
	dir := t.TempDir()
	tok := filepath.Join(dir, "token")
	if err := os.WriteFile(tok, []byte("sa-jwt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{
		VaultAddr: addr, AuthMount: "kubernetes", AuthRole: "agent", TokenFile: tok, CredsPath: "/kubernetes/creds/readonly/",
		Namespace: "autosre", ClusterWide: true, Server: "https://kubernetes.default.svc", CAFile: "/ca/ca.crt",
		Kubeconfig: filepath.Join(dir, "home", ".kube", "config"), Log: slog.New(slog.DiscardHandler),
	}
}

func readKubeconfig(t *testing.T, path string) kubeconfig {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var kc kubeconfig
	if err := json.Unmarshal(b, &kc); err != nil {
		t.Fatal(err)
	}
	return kc
}

func TestStartWritesKubeconfig(t *testing.T) {
	f := &fakeVault{}
	srv := startVault(t, f)
	cfg := testConfig(t, srv.URL)
	waits := make(chan time.Duration, 1)
	cfg.After = func(d time.Duration) <-chan time.Time { waits <- d; return make(chan time.Time) }
	ctx, cancel := context.WithCancel(context.Background())
	a, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if f.lastMint["kubernetes_namespace"] != "autosre" || f.lastMint["ttl"] != "600s" || f.lastMint["cluster_role_binding"] != true {
		t.Fatalf("mint body %v", f.lastMint)
	}
	fi, err := os.Stat(cfg.Kubeconfig)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("kubeconfig mode %v %v", fi, err)
	}
	kc := readKubeconfig(t, cfg.Kubeconfig)
	if kc.CurrentContext != "autosre" || len(kc.Clusters) != 1 || kc.Clusters[0].Cluster.Server != "https://kubernetes.default.svc" ||
		kc.Clusters[0].Cluster.CertificateAuthority != "/ca/ca.crt" || len(kc.Users) != 1 || kc.Users[0].User.Token != "kube-1" ||
		len(kc.Contexts) != 1 || kc.Contexts[0].Context.User != "autosre" || kc.Contexts[0].Context.Cluster != "autosre" {
		t.Fatalf("kubeconfig %+v", kc)
	}
	if d := <-waits; d != 210*time.Second {
		t.Fatalf("first refresh after %s, want 70%% of the 300s credential", d)
	}
	cancel()
	<-a.Done()
}

func TestMintBody(t *testing.T) {
	for name, tc := range map[string]struct {
		clusterWide bool
		loginLease  int
		wantTTL     string
		wantRefresh time.Duration
	}{
		"namespaced":         {loginLease: 900, wantTTL: "900s", wantRefresh: 210 * time.Second},
		"short vault token":  {clusterWide: true, loginLease: 120, wantTTL: "600s", wantRefresh: 84 * time.Second},
		"long vault token":   {clusterWide: true, loginLease: 3600, wantTTL: "3600s", wantRefresh: 210 * time.Second},
		"minimum vault life": {loginLease: 600, wantTTL: "600s", wantRefresh: 210 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeVault{loginLease: tc.loginLease}
			srv := startVault(t, f)
			cfg := testConfig(t, srv.URL)
			cfg.ClusterWide = tc.clusterWide
			waits := make(chan time.Duration, 1)
			cfg.After = func(d time.Duration) <-chan time.Time { waits <- d; return make(chan time.Time) }
			ctx, cancel := context.WithCancel(context.Background())
			a, err := Start(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			crb, ok := f.lastMint["cluster_role_binding"]
			if tc.clusterWide && crb != true || !tc.clusterWide && ok {
				t.Errorf("cluster_role_binding = %v (present %v), want cluster-wide %v", crb, ok, tc.clusterWide)
			}
			if f.lastMint["ttl"] != tc.wantTTL {
				t.Errorf("ttl = %v, want %s", f.lastMint["ttl"], tc.wantTTL)
			}
			if d := <-waits; d != tc.wantRefresh {
				t.Errorf("refresh after %s, want %s", d, tc.wantRefresh)
			}
			cancel()
			<-a.Done()
		})
	}
}

func TestRefreshRewritesKubeconfig(t *testing.T) {
	f := &fakeVault{}
	srv := startVault(t, f)
	cfg := testConfig(t, srv.URL)
	tick := make(chan time.Time)
	waits := make(chan time.Duration, 10)
	cfg.After = func(d time.Duration) <-chan time.Time { waits <- d; return tick }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a, err := Start(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	<-waits
	tick <- time.Now()
	if d := <-waits; d != 210*time.Second {
		t.Fatalf("refresh wait %s", d)
	}
	if kc := readKubeconfig(t, cfg.Kubeconfig); kc.Users[0].User.Token != "kube-2" {
		t.Fatalf("token after refresh %q", kc.Users[0].User.Token)
	}
	f.mu.Lock()
	logins := f.logins
	f.failMint = true
	f.mu.Unlock()
	if logins != 2 {
		t.Fatalf("refresh must log in again, logins = %d", logins)
	}
	tick <- time.Now()
	if d := <-waits; d != retryDelay {
		t.Fatalf("failed refresh retries after %s", d)
	}
	if kc := readKubeconfig(t, cfg.Kubeconfig); kc.Users[0].User.Token != "kube-2" {
		t.Fatalf("a failed refresh must keep the last kubeconfig, got %q", kc.Users[0].User.Token)
	}
	entries, _ := os.ReadDir(filepath.Dir(cfg.Kubeconfig))
	if len(entries) != 1 {
		t.Fatalf("temporary files left behind: %v", entries)
	}
	cancel()
	<-a.Done()
}

func TestStartFailures(t *testing.T) {
	f := &fakeVault{failMint: true}
	srv := startVault(t, f)
	cfg := testConfig(t, srv.URL)
	_, err := Start(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("mint failure: %v", err)
	}
	if strings.Contains(err.Error(), "vt-1") || strings.Contains(err.Error(), "sa-jwt") {
		t.Fatalf("error leaks a token: %v", err)
	}
	if _, err := os.Stat(cfg.Kubeconfig); !os.IsNotExist(err) {
		t.Fatalf("kubeconfig written after a failure: %v", err)
	}

	cfg.TokenFile = filepath.Join(t.TempDir(), "missing")
	if _, err := Start(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "service account token") {
		t.Fatalf("missing token file: %v", err)
	}
	if _, err := Start(context.Background(), Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}

func TestNextRefresh(t *testing.T) {
	for life, want := range map[time.Duration]time.Duration{0: retryDelay, -time.Second: retryDelay, 600 * time.Second: 420 * time.Second, 10 * time.Second: 7 * time.Second} {
		if got := nextRefresh(life); got != want {
			t.Errorf("nextRefresh(%s) = %s, want %s", life, got, want)
		}
	}
}
