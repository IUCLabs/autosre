// Package kubeaccess gives the investigation agent Kubernetes access: it logs in to Vault with the pod's projected service account
// token, mints a short-lived service account token from a Vault kubernetes secrets engine role, writes a kubeconfig for it and keeps
// minting a new one before the old one expires.
package kubeaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// refreshAt is the fraction of the shorter of the Vault token's and the credential's lifetimes after which they are minted again.
const refreshAt = 0.7

// retryDelay is how long a failed refresh waits before trying again.
const retryDelay = 30 * time.Second

// maxResponse bounds what is read from Vault.
const maxResponse = 1 << 20

// minTTL is the shortest token Kubernetes' TokenRequest issues; Vault caps a longer ask to the Vault token's lifetime.
const minTTL = 10 * time.Minute

// Config says where to log in, what to mint and where to write the kubeconfig.
type Config struct {
	// VaultAddr is Vault's base URL.
	VaultAddr string
	// AuthMount and AuthRole are the Vault kubernetes auth mount and role the pod logs in with.
	AuthMount string
	AuthRole  string
	// TokenFile holds the pod's Vault-audience service account token; it is read on every login, since kubelet rotates it.
	TokenFile string
	// CredsPath is the secrets engine path that mints a token, such as kubernetes/creds/readonly.
	CredsPath string
	// Namespace is the namespace the credential is minted in.
	Namespace string
	// ClusterWide asks for a ClusterRoleBinding, so the token works in every namespace, rather than a RoleBinding in Namespace.
	ClusterWide bool
	// Server and CAFile are the API server URL and its CA bundle written into the kubeconfig.
	Server string
	CAFile string
	// Kubeconfig is the file written; it is replaced atomically on every refresh.
	Kubeconfig string

	HTTPClient *http.Client
	Log        *slog.Logger
	// After waits for a duration; nil means time.After.
	After func(time.Duration) <-chan time.Time
}

// Access is a working kubeconfig that is kept fresh until its context ends.
type Access struct {
	cfg  Config
	done chan struct{}
}

// Start mints the first credential and writes the kubeconfig, then refreshes it in the background until ctx ends.
func Start(ctx context.Context, cfg Config) (*Access, error) {
	if cfg.VaultAddr == "" || cfg.AuthMount == "" || cfg.AuthRole == "" || cfg.TokenFile == "" || cfg.CredsPath == "" || cfg.Server == "" ||
		cfg.Kubeconfig == "" {
		return nil, errors.New("kube access needs a vault address, auth mount and role, token file, creds path, server and kubeconfig path")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.After == nil {
		cfg.After = time.After
	}
	a := &Access{cfg: cfg, done: make(chan struct{})}
	life, err := a.refresh(ctx)
	if err != nil {
		return nil, err
	}
	go a.loop(ctx, life)
	return a, nil
}

// Done is closed once the refresh loop has stopped.
func (a *Access) Done() <-chan struct{} { return a.done }

func (a *Access) loop(ctx context.Context, life time.Duration) {
	defer close(a.done)
	wait := nextRefresh(life)
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.cfg.After(wait):
		}
		l, err := a.refresh(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			a.cfg.Log.Warn("could not refresh kubernetes credentials; retrying", "err", err, "retry_in", retryDelay)
			wait = retryDelay
			continue
		}
		a.cfg.Log.Info("kubernetes credentials refreshed", "lifetime", l)
		wait = nextRefresh(l)
	}
}

// nextRefresh is when a credential living life is minted again; with no known lifetime it is retried at retryDelay.
func nextRefresh(life time.Duration) time.Duration {
	if life <= 0 {
		return retryDelay
	}
	return time.Duration(float64(life) * refreshAt)
}

// refresh logs in, mints a credential and rewrites the kubeconfig; it returns how long the credential is good for.
func (a *Access) refresh(ctx context.Context) (time.Duration, error) {
	vaultToken, tokenLife, err := a.login(ctx)
	if err != nil {
		return 0, err
	}
	kubeToken, credLife, err := a.mint(ctx, vaultToken, tokenLife)
	if err != nil {
		return 0, err
	}
	if err := writeKubeconfig(a.cfg.Kubeconfig, a.cfg.Server, a.cfg.CAFile, kubeToken); err != nil {
		return 0, fmt.Errorf("write kubeconfig: %w", err)
	}
	life := tokenLife
	if credLife > 0 && (life <= 0 || credLife < life) {
		life = credLife
	}
	return life, nil
}

func (a *Access) login(ctx context.Context) (string, time.Duration, error) {
	jwt, err := os.ReadFile(a.cfg.TokenFile)
	if err != nil {
		return "", 0, fmt.Errorf("read service account token: %w", err)
	}
	var resp struct {
		Auth *struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	body := map[string]string{"role": a.cfg.AuthRole, "jwt": strings.TrimSpace(string(jwt))}
	if err := a.post(ctx, "auth/"+strings.Trim(a.cfg.AuthMount, "/")+"/login", "", body, &resp); err != nil {
		return "", 0, fmt.Errorf("vault login: %w", err)
	}
	if resp.Auth == nil || resp.Auth.ClientToken == "" {
		return "", 0, errors.New("vault login: no client token in the response")
	}
	return resp.Auth.ClientToken, time.Duration(resp.Auth.LeaseDuration) * time.Second, nil
}

func (a *Access) mint(ctx context.Context, vaultToken string, ttl time.Duration) (string, time.Duration, error) {
	body := map[string]any{"kubernetes_namespace": a.cfg.Namespace}
	if a.cfg.ClusterWide {
		body["cluster_role_binding"] = true
	}
	if ttl > 0 {
		body["ttl"] = fmt.Sprintf("%ds", int64(max(ttl, minTTL)/time.Second))
	}
	var resp struct {
		LeaseDuration int64 `json:"lease_duration"`
		Data          *struct {
			ServiceAccountToken string `json:"service_account_token"`
		} `json:"data"`
	}
	if err := a.post(ctx, strings.Trim(a.cfg.CredsPath, "/"), vaultToken, body, &resp); err != nil {
		return "", 0, fmt.Errorf("mint kubernetes credentials: %w", err)
	}
	if resp.Data == nil || resp.Data.ServiceAccountToken == "" {
		return "", 0, errors.New("mint kubernetes credentials: no service_account_token in the response")
	}
	return resp.Data.ServiceAccountToken, time.Duration(resp.LeaseDuration) * time.Second, nil
}

// post sends body to a Vault API path and decodes the answer; errors carry Vault's status and error strings, never the body sent.
func (a *Access) post(ctx context.Context, path, token string, body any, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.cfg.VaultAddr, "/")+"/v1/"+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := a.cfg.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Errors []string `json:"errors"`
		}
		_ = json.Unmarshal(raw, &e)
		if len(e.Errors) > 0 {
			return fmt.Errorf("vault answered %d: %s", resp.StatusCode, strings.Join(e.Errors, "; "))
		}
		return fmt.Errorf("vault answered %d", resp.StatusCode)
	}
	return json.Unmarshal(raw, out)
}

// kubeconfig is the subset of a kubeconfig file kubectl needs; JSON is valid YAML, so kubectl reads it as written.
type kubeconfig struct {
	APIVersion     string         `json:"apiVersion"`
	Kind           string         `json:"kind"`
	Clusters       []namedCluster `json:"clusters"`
	Users          []namedUser    `json:"users"`
	Contexts       []namedContext `json:"contexts"`
	CurrentContext string         `json:"current-context"`
}

type namedCluster struct {
	Name    string `json:"name"`
	Cluster struct {
		Server               string `json:"server"`
		CertificateAuthority string `json:"certificate-authority,omitempty"`
	} `json:"cluster"`
}

type namedUser struct {
	Name string `json:"name"`
	User struct {
		Token string `json:"token"`
	} `json:"user"`
}

type namedContext struct {
	Name    string `json:"name"`
	Context struct {
		Cluster string `json:"cluster"`
		User    string `json:"user"`
	} `json:"context"`
}

const kubeName = "autosre"

// writeKubeconfig writes the kubeconfig 0600 through a temporary file in the same directory, so kubectl never reads half of one.
func writeKubeconfig(path, server, caFile, token string) error {
	kc := kubeconfig{APIVersion: "v1", Kind: "Config", CurrentContext: kubeName}
	c := namedCluster{Name: kubeName}
	c.Cluster.Server, c.Cluster.CertificateAuthority = server, caFile
	u := namedUser{Name: kubeName}
	u.User.Token = token
	x := namedContext{Name: kubeName}
	x.Context.Cluster, x.Context.User = kubeName, kubeName
	kc.Clusters, kc.Users, kc.Contexts = []namedCluster{c}, []namedUser{u}, []namedContext{x}
	b, err := json.MarshalIndent(kc, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".kubeconfig-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
