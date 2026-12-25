// Package oidctest runs an in-process OIDC issuer on 127.0.0.1 that signs ID tokens with an in-memory RSA key.
package oidctest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// Defaults matching an Authentik application named autosre.
const (
	Path          = "/application/o/autosre/"
	Audience      = "autosre"
	UserGroup     = "akP-autosre-user"
	ApproverGroup = "akP-autosre-approver"
)

// Issuer serves discovery and a JWKS until the test ends.
type Issuer struct {
	URL       string
	mu        sync.Mutex
	key       *rsa.PrivateKey
	kid       string
	jwksHits  atomic.Int64
	discovery atomic.Int64
	jwksDown  atomic.Bool
}

// NewKey returns a fresh RSA key, e.g. to forge tokens with.
func NewKey(t testing.TB) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// New starts an issuer; it is closed in t's cleanup.
func New(t testing.TB) *Issuer {
	t.Helper()
	is := &Issuer{key: NewKey(t), kid: "k1"}
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	is.URL = srv.URL + Path
	mux.HandleFunc("GET "+Path+".well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		is.discovery.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                is.URL,
			"jwks_uri":                              srv.URL + Path + "jwks/",
			"authorization_endpoint":                srv.URL + "/authorize",
			"token_endpoint":                        srv.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("GET "+Path+"jwks/", func(w http.ResponseWriter, _ *http.Request) {
		is.jwksHits.Add(1)
		if is.jwksDown.Load() {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		is.mu.Lock()
		defer is.mu.Unlock()
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &is.key.PublicKey, KeyID: is.kid, Algorithm: "RS256", Use: "sig"}}})
	})
	return is
}

// Claims returns a currently valid claim set for user holding groups.
func (is *Issuer) Claims(user string, groups ...string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":                is.URL,
		"aud":                Audience,
		"sub":                "sub-" + user,
		"iat":                now.Unix(),
		"nbf":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
		"preferred_username": user,
		"email":              user + "@example.net",
		"ak_groups":          groups,
	}
}

// Sign signs claims with the issuer's current key.
func (is *Issuer) Sign(t testing.TB, claims map[string]any) string {
	is.mu.Lock()
	defer is.mu.Unlock()
	return SignWith(t, is.key, is.kid, claims)
}

// Token signs a valid token for user holding groups.
func (is *Issuer) Token(t testing.TB, user string, groups ...string) string {
	return is.Sign(t, is.Claims(user, groups...))
}

// KeyID is the issuer's current key ID.
func (is *Issuer) KeyID() string {
	is.mu.Lock()
	defer is.mu.Unlock()
	return is.kid
}

// PublicKey is the issuer's current public key, e.g. to try it as an HMAC secret.
func (is *Issuer) PublicKey() *rsa.PublicKey {
	is.mu.Lock()
	defer is.mu.Unlock()
	return &is.key.PublicKey
}

// Rotate replaces the signing key and its key ID.
func (is *Issuer) Rotate(t testing.TB, kid string) {
	k := NewKey(t)
	is.mu.Lock()
	defer is.mu.Unlock()
	is.key, is.kid = k, kid
}

// FailJWKS makes the key set endpoint answer 500 while down is true; discovery still works.
func (is *Issuer) FailJWKS(down bool) { is.jwksDown.Store(down) }

// JWKSHits and DiscoveryHits count requests served.
func (is *Issuer) JWKSHits() int64      { return is.jwksHits.Load() }
func (is *Issuer) DiscoveryHits() int64 { return is.discovery.Load() }

// SignWith signs claims with any key, e.g. to forge a token.
func SignWith(t testing.TB, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", kid).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := s.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return out
}
