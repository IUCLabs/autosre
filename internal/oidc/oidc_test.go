package oidc

import (
	"context"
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

func TestVerifyMapsClaims(t *testing.T) {
	is := oidctest.New(t)
	v := newVerifier(t, is)
	ctx := context.Background()

	a, err := v.Verify(ctx, is.Sign(t, is.Claims("ben", userGroup, apprGroup)))
	if err != nil {
		t.Fatal(err)
	}
	if a != (auth.Actor{Name: "ben", Class: auth.ClassHuman, Approver: true}) {
		t.Fatalf("approver: got %+v", a)
	}
	a, err = v.Verify(ctx, is.Sign(t, is.Claims("alice", userGroup)))
	if err != nil || a.Approver || a.Name != "alice" || a.Class != auth.ClassHuman {
		t.Fatalf("non-approver: got %+v %v", a, err)
	}
	c := is.Claims("carol", userGroup)
	delete(c, "preferred_username")
	if a, err = v.Verify(ctx, is.Sign(t, c)); err != nil || a.Name != "carol@example.net" {
		t.Fatalf("email fallback: got %+v %v", a, err)
	}
	if is.DiscoveryHits() != 1 || is.JWKSHits() != 1 {
		t.Fatalf("discovery %d, jwks %d: want both cached after the first call", is.DiscoveryHits(), is.JWKSHits())
	}
}

func TestVerifyRejects(t *testing.T) {
	is := oidctest.New(t)
	v := newVerifier(t, is)
	forger := oidctest.NewKey(t)
	for name, c := range map[string]struct {
		token     func() string
		forbidden bool
	}{
		"forged signature": {token: func() string { return oidctest.SignWith(t, forger, is.KeyID(), is.Claims("ben", userGroup, apprGroup)) }},
		"unknown key id":   {token: func() string { return oidctest.SignWith(t, forger, "other", is.Claims("ben", userGroup)) }},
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
		"garbage":          {token: func() string { return "not.a.jwt" }},
		"no name":          {token: func() string { c := is.Claims("", userGroup); c["email"] = ""; return is.Sign(t, c) }},
		"reserved name":    {token: func() string { return is.Sign(t, is.Claims("autosre", userGroup)) }},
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
	}
}

func TestExpiryLeeway(t *testing.T) {
	is := oidctest.New(t)
	v := newVerifier(t, is)
	c := is.Claims("ben", userGroup)
	c["exp"] = time.Now().Add(-10 * time.Second).Unix()
	if _, err := v.Verify(context.Background(), is.Sign(t, c)); err != nil {
		t.Fatalf("token 10s past exp rejected inside the %s leeway: %v", DefaultLeeway, err)
	}
}

func TestKeyRotationRefetchesJWKS(t *testing.T) {
	is := oidctest.New(t)
	v := newVerifier(t, is)
	if _, err := v.Verify(context.Background(), is.Sign(t, is.Claims("ben", userGroup))); err != nil {
		t.Fatal(err)
	}
	is.Rotate(t, "k2")
	if _, err := v.Verify(context.Background(), is.Sign(t, is.Claims("ben", userGroup))); err != nil {
		t.Fatalf("rotated key: %v", err)
	}
	if is.JWKSHits() != 2 {
		t.Fatalf("jwks fetched %d times, want 2", is.JWKSHits())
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
	now := time.Now()
	v, err := New(Config{IssuerURL: srv.URL + issuerPath, Audience: audience, UserGroup: userGroup, Now: func() time.Time { return now }})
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
	now = now.Add(discoveryRetry)
	_, _ = v.Verify(context.Background(), "x.y.z")
	if hits.Load() != 2 {
		t.Fatalf("issuer asked %d times after the retry window", hits.Load())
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
