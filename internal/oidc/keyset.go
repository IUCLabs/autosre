package oidc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

const (
	// refetchFloor bounds JWKS requests, so tokens naming unknown keys cannot make autosre hammer the issuer.
	refetchFloor = 10 * time.Second
	maxJWKSBody  = 1 << 20
)

// asymmetricAlgs are the only algorithms accepted, whatever the issuer advertises; HMAC and none never verify.
var asymmetricAlgs = []jose.SignatureAlgorithm{
	jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.ES256, jose.ES384, jose.ES512, jose.EdDSA,
}

func signingAlgs(advertised []string) []string {
	var out []string
	for _, a := range advertised {
		for _, ok := range asymmetricAlgs {
			if a == string(ok) {
				out = append(out, a)
			}
		}
	}
	return out
}

type fetchFailureKey struct{}

// fetchFailure carries a JWKS fetch error past go-oidc, which flattens the key set's error into text.
type fetchFailure struct{ err error }

// keySet is a go-oidc KeySet that refetches on an unknown key at most once per refetchFloor.
type keySet struct {
	url    string
	client *http.Client
	now    func() time.Time
	gate   chan struct{}

	mu        sync.Mutex
	keys      []jose.JSONWebKey
	fetchedAt time.Time
	fetchErr  error
}

func newKeySet(url string, client *http.Client, now func() time.Time) *keySet {
	return &keySet{url: url, client: client, now: now, gate: make(chan struct{}, 1)}
}

// VerifySignature is called by go-oidc after it has checked the algorithm against the verifier's list.
func (k *keySet) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(raw, asymmetricAlgs)
	if err != nil {
		return nil, fmt.Errorf("malformed jwt: %w", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, errors.New("token must carry exactly one signature")
	}
	if payload, ok := verifyWith(jws, k.cachedKeys()); ok {
		return payload, nil
	}
	keys, err := k.refresh(ctx)
	if err != nil {
		if f, ok := ctx.Value(fetchFailureKey{}).(*fetchFailure); ok {
			f.err = err
		}
		return nil, err
	}
	if payload, ok := verifyWith(jws, keys); ok {
		return payload, nil
	}
	return nil, errors.New("no published key verifies the token")
}

func verifyWith(jws *jose.JSONWebSignature, keys []jose.JSONWebKey) ([]byte, bool) {
	h := jws.Signatures[0].Header
	for _, key := range keys {
		if h.KeyID != "" && key.KeyID != h.KeyID {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != h.Algorithm {
			continue
		}
		if payload, err := jws.Verify(&key); err == nil {
			return payload, true
		}
	}
	return nil, false
}

func (k *keySet) cachedKeys() []jose.JSONWebKey {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.keys
}

// recent returns the last fetch's outcome while it is younger than refetchFloor.
func (k *keySet) recent() ([]jose.JSONWebKey, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fetchedAt.IsZero() || k.now().Sub(k.fetchedAt) >= refetchFloor {
		return nil, false, nil
	}
	return k.keys, true, k.fetchErr
}

func (k *keySet) refresh(ctx context.Context) ([]jose.JSONWebKey, error) {
	if keys, ok, err := k.recent(); ok {
		return keys, err
	}
	select {
	case k.gate <- struct{}{}:
		defer func() { <-k.gate }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if keys, ok, err := k.recent(); ok {
		return keys, err
	}
	keys, err := k.fetch(ctx)
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.fetchedAt, k.fetchErr = k.now(), err
	if err != nil {
		return nil, err
	}
	k.keys = keys
	return keys, nil
}

func (k *keySet) fetch(ctx context.Context) ([]jose.JSONWebKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch jwks: %s", resp.Status)
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBody)).Decode(&set); err != nil {
		return nil, fmt.Errorf("decode jwks: %w", err)
	}
	var keys []jose.JSONWebKey
	for _, raw := range set.Keys {
		var key jose.JSONWebKey
		if json.Unmarshal(raw, &key) != nil || !key.IsPublic() || (key.Use != "" && key.Use != "sig") {
			continue
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks holds no usable signing key")
	}
	return keys, nil
}
