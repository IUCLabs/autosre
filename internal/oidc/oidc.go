// Package oidc verifies people's OIDC ID tokens, as forwarded by a delegate
// such as the wiki, and turns them into human actors.
package oidc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	gooidc "github.com/coreos/go-oidc/v3/oidc"

	"github.com/IUCLabs/autosre/internal/auth"
)

// Defaults for Config fields left zero.
const (
	DefaultGroupsClaim = "ak_groups"
	DefaultLeeway      = 30 * time.Second
	DefaultTimeout     = 10 * time.Second
	// discoveryRetry stops a down issuer from being asked on every request.
	discoveryRetry = 10 * time.Second
	maxNameLen     = 128
)

// Config describes the issuer and how its claims map to an actor.
type Config struct {
	IssuerURL     string
	Audience      string
	GroupsClaim   string
	UserGroup     string
	ApproverGroup string
	// CAFile adds a PEM CA to the system pool for the issuer's TLS.
	CAFile string
	Leeway time.Duration
	// HTTPClient replaces the client built from CAFile; tests use it.
	HTTPClient *http.Client
	Now        func() time.Time
}

// Verifier checks ID tokens against the issuer's published keys, discovering them on first use.
type Verifier struct {
	cfg    Config
	client *http.Client

	mu       sync.Mutex
	verifier *gooidc.IDTokenVerifier
	failedAt time.Time
}

// New validates cfg and builds a Verifier; it does not contact the issuer.
func New(cfg Config) (*Verifier, error) {
	if cfg.IssuerURL == "" || cfg.Audience == "" || cfg.UserGroup == "" {
		return nil, errors.New("oidc needs an issuer, an audience and a user group")
	}
	if cfg.GroupsClaim == "" {
		cfg.GroupsClaim = DefaultGroupsClaim
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = DefaultLeeway
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	client := cfg.HTTPClient
	if client == nil {
		var err error
		if client, err = httpClient(cfg.CAFile); err != nil {
			return nil, err
		}
	}
	return &Verifier{cfg: cfg, client: client}, nil
}

func httpClient(caFile string) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("read oidc_ca_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("oidc_ca_file holds no PEM certificate")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: DefaultTimeout}, nil
}

// idVerifier discovers the issuer once; the key set it holds refetches the JWKS when it meets an unknown key ID.
func (v *Verifier) idVerifier(ctx context.Context) (*gooidc.IDTokenVerifier, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.verifier != nil {
		return v.verifier, nil
	}
	if !v.failedAt.IsZero() && v.cfg.Now().Sub(v.failedAt) < discoveryRetry {
		return nil, fmt.Errorf("%w: discovery failed recently", auth.ErrUnavailable)
	}
	p, err := gooidc.NewProvider(gooidc.ClientContext(context.WithoutCancel(ctx), v.client), v.cfg.IssuerURL)
	if err != nil {
		v.failedAt = v.cfg.Now()
		return nil, fmt.Errorf("%w: %w", auth.ErrUnavailable, err)
	}
	leeway := v.cfg.Leeway
	v.verifier = p.Verifier(&gooidc.Config{
		ClientID: v.cfg.Audience,
		Now:      func() time.Time { return v.cfg.Now().Add(-leeway) },
	})
	return v.verifier, nil
}

// Verify checks the token's signature, issuer, audience and lifetime, then maps its claims to a human.
func (v *Verifier) Verify(ctx context.Context, raw string) (auth.Actor, error) {
	iv, err := v.idVerifier(ctx)
	if err != nil {
		return auth.Actor{}, err
	}
	tok, err := iv.Verify(ctx, raw)
	if err != nil {
		return auth.Actor{}, err
	}
	var claims map[string]json.RawMessage
	if err := tok.Claims(&claims); err != nil {
		return auth.Actor{}, err
	}
	groups, err := stringList(claims[v.cfg.GroupsClaim])
	if err != nil {
		return auth.Actor{}, fmt.Errorf("claim %s: %w", v.cfg.GroupsClaim, err)
	}
	if !slices.Contains(groups, v.cfg.UserGroup) {
		return auth.Actor{}, fmt.Errorf("%w: not in group %s", auth.ErrForbidden, v.cfg.UserGroup)
	}
	name := claimString(claims["preferred_username"])
	if name == "" {
		name = claimString(claims["email"])
	}
	if !validName(name) {
		return auth.Actor{}, errors.New("token has no usable preferred_username or email")
	}
	approver := v.cfg.ApproverGroup != "" && slices.Contains(groups, v.cfg.ApproverGroup)
	return auth.Actor{Name: name, Class: auth.ClassHuman, Approver: approver}, nil
}

func stringList(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("must be a list of strings")
	}
	return out, nil
}

func claimString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

// validName keeps audit values printable and off the system actor's name.
func validName(s string) bool {
	if s == "" || s == auth.System.Name || utf8.RuneCountInString(s) > maxNameLen {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}
