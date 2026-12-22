package issue

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClientCachesAndRefreshesToken(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	cl := gh.client(t, nil)
	ctx := context.Background()
	for range 3 {
		if _, err := cl.CreateIssue(ctx, "IUCLabs/argocd-apps", NewIssue{Title: "t", Body: "b"}); err != nil {
			t.Fatal(err)
		}
	}
	if n := gh.count(&gh.tokenCalls); n != 1 {
		t.Fatalf("token minted %d times for 3 calls", n)
	}
	c.Advance(56 * time.Minute)
	if _, _, err := cl.FindByMarker(ctx, "IUCLabs/argocd-apps", "x", c.Now()); err != nil {
		t.Fatal(err)
	}
	if n := gh.count(&gh.tokenCalls); n != 2 {
		t.Fatalf("token not refreshed near expiry: %d mints", n)
	}
}

// A revoked token gets a 401; the next call must mint a fresh one rather than reuse it until expiry.
func TestClientDropsRejectedToken(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	cl := gh.client(t, nil)
	ctx := context.Background()
	if _, err := cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"}); err != nil {
		t.Fatal(err)
	}
	gh.mu.Lock()
	gh.tokens = map[string]bool{}
	gh.mu.Unlock()
	_, err := cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 401 || apiErr.Ambiguous {
		t.Fatalf("err = %v", err)
	}
	if _, err := cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"}); err != nil {
		t.Fatalf("fresh token not minted: %v", err)
	}
}

func TestClientRateLimits(t *testing.T) {
	reset := newClock().Now().Add(20 * time.Second).Unix()
	cases := []struct {
		name      string
		resp      fakeResponse
		wantSleep time.Duration
	}{
		{"429 retry-after", fakeResponse{status: 429, header: map[string]string{"Retry-After": "2"}}, 2 * time.Second},
		{"403 primary reset", fakeResponse{status: 403, header: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": strconv.FormatInt(reset, 10)}}, 20 * time.Second},
		{"403 secondary no hint", fakeResponse{status: 403, body: `{"message":"You have exceeded a secondary rate limit"}`}, 0},
		{"429 no hint", fakeResponse{status: 429}, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gh := newFakeGitHub(t, newClock())
			gh.createHook = func(n int) *fakeResponse {
				if n == 1 {
					r := tc.resp
					return &r
				}
				return nil
			}
			var sleeps []time.Duration
			cl := gh.client(t, &sleeps)
			n, err := cl.CreateIssue(context.Background(), "o/r", NewIssue{Title: "t"})
			if tc.wantSleep == 0 {
				var apiErr *APIError
				if !errors.As(err, &apiErr) || apiErr.RetryAfter != rateLimitDefaultWait || apiErr.Ambiguous {
					t.Fatalf("err = %v; a hintless rate limit must defer a minute to the row backoff", err)
				}
				return
			}
			if err != nil || n != 1 {
				t.Fatalf("n=%d err=%v", n, err)
			}
			if !reflect.DeepEqual(sleeps, []time.Duration{tc.wantSleep}) {
				t.Fatalf("sleeps = %v, want [%s]", sleeps, tc.wantSleep)
			}
		})
	}
}

func TestClientDoesNotRetryPermanentErrors(t *testing.T) {
	for _, status := range []int{403, 404, 410, 422} {
		gh := newFakeGitHub(t, newClock())
		gh.createHook = func(int) *fakeResponse {
			return &fakeResponse{status: status, body: `{"message":"secret-host.internal"}`}
		}
		_, err := gh.client(t, nil).CreateIssue(context.Background(), "o/r", NewIssue{Title: "t"})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != status || apiErr.RetryAfter != 0 || apiErr.Ambiguous {
			t.Fatalf("%d: err = %v", status, err)
		}
		if strings.Contains(err.Error(), "secret-host") {
			t.Fatalf("%d: response body leaked into error", status)
		}
		if n := gh.count(&gh.creates); n != 1 {
			t.Fatalf("%d: retried %d times", status, n)
		}
	}
}

func TestClientRetriesSafeCallsOn5xx(t *testing.T) {
	gh := newFakeGitHub(t, newClock())
	gh.listHook = func(n int) *fakeResponse {
		if n <= 2 {
			return &fakeResponse{status: 502}
		}
		return nil
	}
	var sleeps []time.Duration
	_, found, err := gh.client(t, &sleeps).FindByMarker(context.Background(), "o/r", "m", newClock().Now())
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if !reflect.DeepEqual(sleeps, []time.Duration{time.Second, 2 * time.Second}) {
		t.Fatalf("sleeps = %v, want exponential backoff", sleeps)
	}
	gh.listHook = func(int) *fakeResponse { return &fakeResponse{status: 500} }
	_, _, err = gh.client(t, nil).FindByMarker(context.Background(), "o/r", "m", newClock().Now())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Stage != StageSearch || apiErr.Ambiguous {
		t.Fatalf("err = %v", err)
	}
}

func TestFindByMarkerPagesAndStops(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	since := c.Now()
	var issues []*fakeIssue
	for i := 1; i <= 250; i++ {
		issues = append(issues, &fakeIssue{Number: i, Body: "body " + strconv.Itoa(i), CreatedAt: since.Add(time.Duration(i) * time.Second)})
	}
	issues[9].Body = "x " + Marker(testRef) + " y"
	gh.issues["o/r"] = issues
	n, found, err := gh.client(t, nil).FindByMarker(context.Background(), "o/r", Marker(testRef), since)
	if err != nil || !found || n != 10 {
		t.Fatalf("n=%d found=%v err=%v", n, found, err)
	}
	if l := gh.count(&gh.lists); l != 3 {
		t.Fatalf("listed %d pages, want 3", l)
	}
	for i := range 1001 {
		gh.issues["big/r"] = append(gh.issues["big/r"], &fakeIssue{Number: i + 1, CreatedAt: since})
	}
	if _, _, err := gh.client(t, nil).FindByMarker(context.Background(), "big/r", "absent", since); err == nil {
		t.Fatal("search past the page cap must fail closed, not report absent")
	}
}

func TestRepoPathRejectsTraversal(t *testing.T) {
	gh := newFakeGitHub(t, newClock())
	for _, repo := range []string{"../app", "o/r/x", "o", "o/../r", ""} {
		if _, err := gh.client(t, nil).CreateIssue(context.Background(), repo, NewIssue{Title: "t"}); err == nil {
			t.Errorf("%q accepted", repo)
		}
	}
	if n := gh.count(&gh.creates); n != 0 {
		t.Fatalf("%d requests sent for invalid repos", n)
	}
}

func TestParsePrivateKey(t *testing.T) {
	k := appKey(t)
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	for name, b := range map[string][]byte{"pkcs1": pkcs1, "pkcs8": pkcs8} {
		got, err := ParsePrivateKey(b)
		if err != nil || !got.Equal(k) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecDER, _ := x509.MarshalPKCS8PrivateKey(ec)
	for name, b := range map[string][]byte{
		"garbage":  []byte("MIIsecretmaterial"),
		"bad body": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: []byte("MIIsecretmaterial")}),
		"ec":       pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}),
	} {
		_, err := ParsePrivateKey(b)
		if err == nil || strings.Contains(err.Error(), "MIIsecret") {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestNewClientValidates(t *testing.T) {
	k := appKey(t)
	for name, o := range map[string]ClientOptions{
		"bad url":    {BaseURL: "api.github.com", AppID: "1", InstallationID: 1, Key: k, Timeout: time.Second},
		"no app":     {BaseURL: "https://api.github.com", InstallationID: 1, Key: k, Timeout: time.Second},
		"no install": {BaseURL: "https://api.github.com", AppID: "1", Key: k, Timeout: time.Second},
		"no key":     {BaseURL: "https://api.github.com", AppID: "1", InstallationID: 1, Timeout: time.Second},
		"no timeout": {BaseURL: "https://api.github.com", AppID: "1", InstallationID: 1, Key: k},
	} {
		if _, err := NewClient(o); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	c, err := NewClient(ClientOptions{BaseURL: "https://api.github.com", AppID: "1", InstallationID: 1, Key: k, Timeout: 7 * time.Second})
	if err != nil || c.http.Timeout != 7*time.Second {
		t.Fatalf("timeout not applied: %v", err)
	}
}
