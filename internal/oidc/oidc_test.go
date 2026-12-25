package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/oidc/oidctest"
)

const (
	issuerPath = oidctest.Path
	audience   = oidctest.Audience
	userGroup  = oidctest.UserGroup
	apprGroup  = oidctest.ApproverGroup
)

func newVerifier(t *testing.T, is *oidctest.Issuer) *Verifier {
	t.Helper()
	v, err := New(Config{IssuerURL: is.URL, Audience: audience, UserGroup: userGroup, ApproverGroup: apprGroup})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// clock is a settable Now so tests can step past refetchFloor and discoveryRetry.
type clock struct{ ns atomic.Int64 }

func newClock() *clock {
	c := &clock{}
	c.ns.Store(time.Now().UnixNano())
	return c
}

func (c *clock) now() time.Time       { return time.Unix(0, c.ns.Load()) }
func (c *clock) step(d time.Duration) { c.ns.Add(int64(d)) }
func (c *clock) config(is *oidctest.Issuer) Config {
	return Config{IssuerURL: is.URL, Audience: audience, UserGroup: userGroup, ApproverGroup: apprGroup, Now: c.now}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// rawJWT builds a compact JWS by hand so tests can use algorithms go-jose will not sign with.
func rawJWT(t *testing.T, header, claims map[string]any, sign func(input string) []byte) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64(h) + "." + b64(c)
	return input + "." + b64(sign(input))
}

func TestVerifyMapsClaims(t *testing.T) {
	is := oidctest.New(t)
	v := newVerifier(t, is)
	ctx := context.Background()

	a, err := v.Verify(ctx, is.Sign(t, is.Claims("ben", userGroup, apprGroup)))
	if err != nil {
		t.Fatal(err)
	}
	if a != (auth.Actor{Name: "ben", Class: auth.ClassHuman, Approver: true, Subject: "sub-ben"}) {
		t.Fatalf("approver: got %+v", a)
	}
	a, err = v.Verify(ctx, is.Sign(t, is.Claims("alice", userGroup)))
	if err != nil || a.Approver || a.Name != "alice" || a.Class != auth.ClassHuman || a.Subject != "sub-alice" {
		t.Fatalf("non-approver: got %+v %v", a, err)
	}
	c := is.Claims("carol", userGroup)
	delete(c, "preferred_username")
	c["email_verified"] = true
	if a, err = v.Verify(ctx, is.Sign(t, c)); err != nil || a.Name != "carol@example.net" {
		t.Fatalf("verified email fallback: got %+v %v", a, err)
	}
	if is.DiscoveryHits() != 1 || is.JWKSHits() != 1 {
		t.Fatalf("discovery %d, jwks %d: want both cached after the first call", is.DiscoveryHits(), is.JWKSHits())
	}
}

func TestVerifyRejects(t *testing.T) {
	is := oidctest.New(t)
	v := newVerifier(t, is)
	forger := oidctest.NewKey(t)
	pubPEM := func() []byte {
		der, err := x509.MarshalPKIXPublicKey(is.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	hmacWith := func(key []byte) func(string) []byte {
		return func(input string) []byte {
			m := hmac.New(sha256.New, key)
			m.Write([]byte(input))
			return m.Sum(nil)
		}
	}
	for name, c := range map[string]struct {
		token     func() string
		forbidden bool
	}{
		"forged signature": {token: func() string { return oidctest.SignWith(t, forger, is.KeyID(), is.Claims("ben", userGroup, apprGroup)) }},
		"unknown key id":   {token: func() string { return oidctest.SignWith(t, forger, "other", is.Claims("ben", userGroup)) }},
		"alg none": {token: func() string {
			return rawJWT(t, map[string]any{"alg": "none", "typ": "JWT", "kid": is.KeyID()}, is.Claims("ben", userGroup, apprGroup), func(string) []byte { return nil })
		}},
		"HS256 keyed with the RSA public key PEM": {token: func() string {
			return rawJWT(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": is.KeyID()}, is.Claims("ben", userGroup, apprGroup), hmacWith(pubPEM()))
		}},
		"HS256 keyed with the RSA modulus": {token: func() string {
			return rawJWT(t, map[string]any{"alg": "HS256", "typ": "JWT", "kid": is.KeyID()}, is.Claims("ben", userGroup, apprGroup), hmacWith(is.PublicKey().N.Bytes()))
		}},
		"wrong issuer": {token: func() string {
			c := is.Claims("ben", userGroup)
			c["iss"] = "https://identity.example.net/application/o/other/"
			return is.Sign(t, c)
		}},
		"wrong audience": {token: func() string {
			c := is.Claims("ben", userGroup)
			c["aud"] = "grafana"
			return is.Sign(t, c)
		}},
		"expired": {token: func() string {
			c := is.Claims("ben", userGroup)
			c["exp"] = time.Now().Add(-2 * time.Minute).Unix()
			return is.Sign(t, c)
		}},
		"not yet valid": {token: func() string {
			c := is.Claims("ben", userGroup)
			c["nbf"] = time.Now().Add(time.Hour).Unix()
			return is.Sign(t, c)
		}},
		"nbf past leeway but inside go-oidc's five minutes": {token: func() string {
			c := is.Claims("ben", userGroup)
			c["nbf"] = time.Now().Add(2 * time.Minute).Unix()
			return is.Sign(t, c)
		}},
		"garbage":          {token: func() string { return "not.a.jwt" }},
		"no name":          {token: func() string { c := is.Claims("", userGroup); c["email"] = ""; return is.Sign(t, c) }},
		"no sub":           {token: func() string { c := is.Claims("ben", userGroup); delete(c, "sub"); return is.Sign(t, c) }},
		"unverified email": {token: func() string { c := is.Claims("ben", userGroup); delete(c, "preferred_username"); return is.Sign(t, c) }},
		"email_verified as a string": {token: func() string {
			c := is.Claims("ben", userGroup)
			delete(c, "preferred_username")
			c["email_verified"] = "true"
			return is.Sign(t, c)
		}},
		"reserved name":    {token: func() string { return is.Sign(t, is.Claims("autosre", userGroup)) }},
		"reserved, cased":  {token: func() string { return is.Sign(t, is.Claims("AutoSRE", userGroup)) }},
		"groups not list":  {token: func() string { c := is.Claims("ben"); c["ak_groups"] = userGroup; return is.Sign(t, c) }},
		"no user group":    {token: func() string { return is.Sign(t, is.Claims("ben", apprGroup)) }, forbidden: true},
		"no groups at all": {token: func() string { c := is.Claims("ben"); delete(c, "ak_groups"); return is.Sign(t, c) }, forbidden: true},
	} {
		a, err := v.Verify(context.Background(), c.token())
		if err == nil {
			t.Errorf("%s: accepted as %+v", name, a)
			continue
		}
		if errors.Is(err, auth.ErrForbidden) != c.forbidden {
			t.Errorf("%s: forbidden = %v, want %v (%v)", name, errors.Is(err, auth.ErrForbidden), c.forbidden, err)
		}
		if errors.Is(err, auth.ErrUnavailable) {
			t.Errorf("%s: reported as unavailable: %v", name, err)
		}
	}
}

func TestLeeway(t *testing.T) {
	is := oidctest.New(t)
	v := newVerifier(t, is)
	c := is.Claims("ben", userGroup)
	c["exp"] = time.Now().Add(-10 * time.Second).Unix()
	if _, err := v.Verify(context.Background(), is.Sign(t, c)); err != nil {
		t.Fatalf("token 10s past exp rejected inside the %s leeway: %v", DefaultLeeway, err)
	}
	c = is.Claims("ben", userGroup)
	c["nbf"] = time.Now().Add(10 * time.Second).Unix()
	if _, err := v.Verify(context.Background(), is.Sign(t, c)); err != nil {
		t.Fatalf("token 10s before nbf rejected inside the %s leeway: %v", DefaultLeeway, err)
	}
}

// Unknown key IDs refetch the JWKS at most once per refetchFloor, so a stream of bad tokens cannot hammer the issuer.
func TestJWKSRefetchFloor(t *testing.T) {
	is := oidctest.New(t)
	clk := newClock()
	v, err := New(clk.config(is))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := v.Verify(ctx, is.Token(t, "ben", userGroup)); err != nil {
		t.Fatal(err)
	}
	forger := oidctest.NewKey(t)
	for i := range 5 {
		if _, err := v.Verify(ctx, oidctest.SignWith(t, forger, "unknown", is.Claims("ben", userGroup))); err == nil {
			t.Fatalf("forged token %d accepted", i)
		}
	}
	if is.JWKSHits() != 1 {
		t.Fatalf("jwks fetched %d times inside the floor, want 1", is.JWKSHits())
	}
	clk.step(refetchFloor)
	_, _ = v.Verify(ctx, oidctest.SignWith(t, forger, "unknown", is.Claims("ben", userGroup)))
	if is.JWKSHits() != 2 {
		t.Fatalf("jwks fetched %d times after the floor, want 2", is.JWKSHits())
	}

	is.Rotate(t, "k2")
	if _, err := v.Verify(ctx, is.Token(t, "ben", userGroup)); err == nil || is.JWKSHits() != 2 {
		t.Fatalf("rotated key inside the floor: err %v, jwks %d", err, is.JWKSHits())
	}
	clk.step(refetchFloor)
	if _, err := v.Verify(ctx, is.Token(t, "ben", userGroup)); err != nil {
		t.Fatalf("rotated key after the floor: %v", err)
	}
	if _, err := v.Verify(ctx, is.Token(t, "alice", userGroup)); err != nil || is.JWKSHits() != 3 {
		t.Fatalf("rotated key cached: err %v, jwks %d", err, is.JWKSHits())
	}
}

// A JWKS failure after discovery succeeded is the issuer being down, not a bad token.
func TestJWKSFailureIsUnavailable(t *testing.T) {
	is := oidctest.New(t)
	clk := newClock()
	v, err := New(clk.config(is))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	is.FailJWKS(true)
	for range 3 {
		if _, err := v.Verify(ctx, is.Token(t, "ben", userGroup)); !errors.Is(err, auth.ErrUnavailable) {
			t.Fatalf("got %v, want ErrUnavailable", err)
		}
	}
	if is.DiscoveryHits() != 1 || is.JWKSHits() != 1 {
		t.Fatalf("discovery %d, jwks %d: want one each inside the floor", is.DiscoveryHits(), is.JWKSHits())
	}
	is.FailJWKS(false)
	clk.step(refetchFloor)
	if _, err := v.Verify(ctx, is.Token(t, "ben", userGroup)); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	is.FailJWKS(true)
	clk.step(refetchFloor)
	if _, err := v.Verify(ctx, is.Token(t, "ben", userGroup)); err != nil {
		t.Fatalf("cached key with the jwks down: %v", err)
	}
}

func TestCustomGroupsClaim(t *testing.T) {
	is := oidctest.New(t)
	v, err := New(Config{IssuerURL: is.URL, Audience: audience, GroupsClaim: "groups", UserGroup: userGroup})
	if err != nil {
		t.Fatal(err)
	}
	c := is.Claims("ben", apprGroup)
	c["groups"] = []string{userGroup, apprGroup}
	a, err := v.Verify(context.Background(), is.Sign(t, c))
	if err != nil || a.Approver {
		t.Fatalf("got %+v %v: user group from custom claim, and no approver group configured", a, err)
	}
}

func TestDiscoveryFailureIsUnavailableAndBackedOff(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); http.NotFound(w, r) }))
	t.Cleanup(srv.Close)
	clk := newClock()
	v, err := New(Config{IssuerURL: srv.URL + issuerPath, Audience: audience, UserGroup: userGroup, Now: clk.now})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := v.Verify(context.Background(), "x.y.z"); !errors.Is(err, auth.ErrUnavailable) {
			t.Fatalf("got %v, want ErrUnavailable", err)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("issuer asked %d times inside the retry window", hits.Load())
	}
	clk.step(discoveryRetry)
	_, _ = v.Verify(context.Background(), "x.y.z")
	if hits.Load() != 2 {
		t.Fatalf("issuer asked %d times after the retry window", hits.Load())
	}
}

// A caller waiting behind a slow discovery gives up with its own context, and a cancelled discovery does not start the backoff.
func TestDiscoveryHonoursCallerContext(t *testing.T) {
	release := make(chan struct{})
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	var released atomic.Bool
	unblock := func() {
		if released.CompareAndSwap(false, true) {
			close(release)
		}
	}
	t.Cleanup(unblock)
	v, err := New(Config{IssuerURL: srv.URL + issuerPath, Audience: audience, UserGroup: userGroup})
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() {
		_, err := v.Verify(context.Background(), "x.y.z")
		first <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := v.Verify(ctx, "x.y.z"); !errors.Is(err, auth.ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiting caller: got %v, want ErrUnavailable from its deadline", err)
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("waiting caller blocked %s past its deadline", waited)
	}
	unblock()
	if err := <-first; !errors.Is(err, auth.ErrUnavailable) {
		t.Fatalf("first caller: %v", err)
	}

	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	v2, err := New(Config{IssuerURL: srv.URL + issuerPath, Audience: audience, UserGroup: userGroup})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v2.Verify(cctx, "x.y.z"); !errors.Is(err, auth.ErrUnavailable) {
		t.Fatalf("cancelled caller: %v", err)
	}
	before := hits.Load()
	_, _ = v2.Verify(context.Background(), "x.y.z")
	if hits.Load() == before {
		t.Fatal("a cancelled discovery started the backoff")
	}
}

func TestSigningAlgsDropsSymmetricAndNone(t *testing.T) {
	got := signingAlgs([]string{"HS256", "none", "RS256", "ES256", "HS512"})
	if len(got) != 2 || got[0] != "RS256" || got[1] != "ES256" {
		t.Fatalf("got %v", got)
	}
}

func TestNewValidates(t *testing.T) {
	for name, c := range map[string]Config{
		"no issuer":     {Audience: audience, UserGroup: userGroup},
		"no audience":   {IssuerURL: "https://id.example.net/", UserGroup: userGroup},
		"no user group": {IssuerURL: "https://id.example.net/", Audience: audience},
		"missing CA":    {IssuerURL: "https://id.example.net/", Audience: audience, UserGroup: userGroup, CAFile: "/nonexistent/ca.pem"},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
