package github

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

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

const testRef = "inc-0123456789abcdef"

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
	if _, _, err := cl.findMarker(ctx, "IUCLabs/argocd-apps", "x", c.Now()); err != nil {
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
	if !errors.As(err, &apiErr) || apiErr.Status != 401 {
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
				if !errors.As(err, &apiErr) || apiErr.RetryAfter != rateLimitDefaultWait {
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
		if !errors.As(err, &apiErr) || apiErr.Status != status || apiErr.RetryAfter != 0 {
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
	_, found, err := gh.client(t, &sleeps).findMarker(context.Background(), "o/r", "m", newClock().Now())
	if err != nil || found {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if !reflect.DeepEqual(sleeps, []time.Duration{time.Second, 2 * time.Second}) {
		t.Fatalf("sleeps = %v, want exponential backoff", sleeps)
	}
	gh.listHook = func(int) *fakeResponse { return &fakeResponse{status: 500} }
	_, _, err = gh.client(t, nil).findMarker(context.Background(), "o/r", "m", newClock().Now())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.Stage != StageSearch {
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
	issues[9].Body = "x " + provider.Marker(testRef) + " y"
	gh.issues["o/r"] = issues
	n, found, err := gh.client(t, nil).findMarker(context.Background(), "o/r", provider.Marker(testRef), since)
	if err != nil || !found || n != 10 {
		t.Fatalf("n=%d found=%v err=%v", n, found, err)
	}
	if l := gh.count(&gh.lists); l != 3 {
		t.Fatalf("listed %d pages, want 3", l)
	}
	for i := range 1001 {
		gh.issues["big/r"] = append(gh.issues["big/r"], &fakeIssue{Number: i + 1, CreatedAt: since})
	}
	if _, _, err := gh.client(t, nil).findMarker(context.Background(), "big/r", "absent", since); err == nil {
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

// One rate limit holds back every later call on the client, token mints included, without a request reaching GitHub.
func TestClientRateLimitBlocksAllCalls(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	gh.tokenHook = func(n int) *fakeResponse {
		if n == 1 {
			return &fakeResponse{status: 429, header: map[string]string{"Retry-After": "900"}}
		}
		return nil
	}
	cl := gh.client(t, nil)
	ctx := context.Background()
	wantBlocked := func(err error, stage string) {
		t.Helper()
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Stage != stage || apiErr.RetryAfter <= 0 || apiErr.RetryAfter > 900*time.Second {
			t.Fatalf("err = %v, want a %s rate limit", err, stage)
		}
	}
	_, err := cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"})
	wantBlocked(err, StageToken)
	c.Advance(time.Minute)
	if got := cl.BlockedFor(); got != 14*time.Minute {
		t.Fatalf("BlockedFor = %s, want 14m", got)
	}
	_, err = cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"})
	wantBlocked(err, StageToken)
	var local *APIError
	if !errors.As(err, &local) || local.Status != 0 || !errors.Is(err, errRateLimited) {
		t.Fatalf("local block err = %#v, want status 0 and errRateLimited", err)
	}
	_, _, err = cl.findMarker(ctx, "o/r", "m", c.Now())
	wantBlocked(err, StageToken)
	if tc, cr, ls := gh.count(&gh.tokenCalls), gh.count(&gh.creates), gh.count(&gh.lists); tc != 1 || cr != 0 || ls != 0 {
		t.Fatalf("requests sent while blocked: tokens=%d creates=%d lists=%d", tc, cr, ls)
	}
	c.Advance(14 * time.Minute)
	if cl.BlockedFor() != 0 {
		t.Fatalf("BlockedFor = %s after the limit lifted", cl.BlockedFor())
	}
	if _, err := cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"}); err != nil {
		t.Fatalf("still blocked after Retry-After: %v", err)
	}

	gh.createHook = func(int) *fakeResponse {
		return &fakeResponse{status: 403, header: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": strconv.FormatInt(c.Now().Add(10*time.Minute).Unix(), 10)}}
	}
	_, err = cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"})
	wantBlocked(err, StageCreate)
	_, _, err = cl.findMarker(ctx, "o/r", "m", c.Now())
	wantBlocked(err, StageSearch)
	if ls := gh.count(&gh.lists); ls != 0 {
		t.Fatalf("list sent while blocked: %d", ls)
	}
}

func TestClientPacesCreates(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	var sleeps []time.Duration
	cl, err := NewClient(ClientOptions{
		BaseURL: gh.srv.URL, AppID: gh.appID, InstallationID: 99, Key: appKey(t), Timeout: 5 * time.Second, Now: c.Now,
		Sleep: func(_ context.Context, d time.Duration) error {
			sleeps = append(sleeps, d)
			c.Advance(d)
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for range 3 {
		if _, err := cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := cl.findMarker(ctx, "o/r", "m", c.Now()); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(sleeps, []time.Duration{createGap, createGap}) {
		t.Fatalf("sleeps = %v, want creates a second apart and reads unpaced", sleeps)
	}
	c.Advance(5 * time.Second)
	if _, err := cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"}); err != nil || len(sleeps) != 2 {
		t.Fatalf("create after a quiet gap slept: %v %v", sleeps, err)
	}
}

func TestClientPaceHonoursCancel(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	cl, err := NewClient(ClientOptions{BaseURL: gh.srv.URL, AppID: gh.appID, InstallationID: 99, Key: appKey(t), Timeout: 5 * time.Second, Now: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.CreateIssue(context.Background(), "o/r", NewIssue{Title: "t"}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = cl.CreateIssue(ctx, "o/r", NewIssue{Title: "t"})
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) >= createGap {
		t.Fatalf("err=%v after %s; cancellation must cut the pacing wait", err, time.Since(start))
	}
	if n := gh.count(&gh.creates); n != 1 {
		t.Fatalf("creates = %d, want the cancelled one unsent", n)
	}
}

func TestFindByMarkerTreatsNullPullRequestAsIssue(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	created := c.Now().Format(time.RFC3339)
	gh.listHook = func(int) *fakeResponse {
		return &fakeResponse{status: 200, body: `[{"number":8,"body":"m","created_at":"` + created + `","pull_request":{"url":"x"}},` +
			`{"number":7,"body":"m","created_at":"` + created + `","pull_request":null}]`}
	}
	n, found, err := gh.client(t, nil).findMarker(context.Background(), "o/r", "m", c.Now())
	if err != nil || !found || n != 7 {
		t.Fatalf("n=%d found=%v err=%v", n, found, err)
	}
}

func TestClientIsAProvider(t *testing.T) {
	c := newClock()
	gh := newFakeGitHub(t, c)
	var p provider.Provider = gh.client(t, nil)
	if p.Name() != "github" || !p.Capabilities().Labels || p.Capabilities().Private {
		t.Fatalf("name=%q caps=%+v", p.Name(), p.Capabilities())
	}
	for path, ok := range map[string]bool{"IUCLabs/autosre": true, "o/r.git": false, "o": false, "o/r/x": false} {
		if _, err := p.ValidTarget(path); (err == nil) != ok {
			t.Errorf("ValidTarget(%q) err=%v", path, err)
		}
	}
	ctx := context.Background()
	id, err := p.Create(ctx, "o/r", provider.Issue{Ref: testRef, Title: "t", Body: provider.Marker(testRef) + "\nb", Labels: []string{"sre-incident"}})
	if err != nil || id != "1" {
		t.Fatalf("id=%q err=%v", id, err)
	}
	if got := gh.all("o/r"); len(got) != 1 || got[0].Labels[0] != "sre-incident" {
		t.Fatalf("issues = %+v", got)
	}
	if perms := gh.perms(); perms[0]["issues"] != "write" || len(perms[0]) != 1 {
		t.Fatalf("installation token not narrowed to issues:write: %v", perms)
	}
	found, ok, err := p.FindByMarker(ctx, "o/r", testRef, c.Now())
	if err != nil || !ok || found != "1" {
		t.Fatalf("found=%q ok=%v err=%v", found, ok, err)
	}
	if _, ok, err := p.FindByMarker(ctx, "o/r", "inc-ffffffffffffffff", c.Now()); err != nil || ok {
		t.Fatalf("other ref found: ok=%v err=%v", ok, err)
	}
}

func TestClientMarksMalformedRequestsPermanent(t *testing.T) {
	const validation = `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"invalid","field":"labels"}]}`
	for _, tc := range []struct {
		name      string
		status    int
		body      string
		permanent bool
	}{
		{"bad request", 400, "{}", true},
		{"validation", 422, validation, true},
		{"spam", 422, `{"message":"Validation Failed","errors":[{"code":"custom","message":"endpoint has been spammed"}]}`, false},
		{"too quickly", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"custom","field":"title","message":"was submitted too quickly"}]}`, false},
		{"too quickly without code", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","field":"title","message":"was submitted too quickly"}]}`, false},
		{"custom code", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"custom","field":"body","message":"is not allowed"}]}`, false},
		{"body too long", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"custom","field":"body","message":"body is too long (maximum is 65536 characters)"}]}`, true},
		{"title too long", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"custom","field":"title","message":"title is too long (maximum is 256 characters)"}]}`, true},
		{"too long without field", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"custom","message":"body is too long"}]}`, false},
		{"missing field", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"missing_field","field":"title"}]}`, true},
		{"mixed errors", 422, `{"message":"Validation Failed","errors":[{"resource":"Issue","code":"invalid","field":"labels"},{"resource":"Issue","code":"custom","message":"was submitted too quickly"}]}`, false},
		{"string error", 422, `{"message":"Validation Failed","errors":["was submitted too quickly"]}`, false},
		{"bare 422", 422, "{}", false},
		{"422 no errors", 422, `{"message":"Validation Failed"}`, false},
		{"truncated 422", 422, validation[:40], false},
		{"not found", 404, "{}", false},
		{"forbidden", 403, "{}", false},
	} {
		gh := newFakeGitHub(t, newClock())
		gh.createHook = func(int) *fakeResponse { return &fakeResponse{status: tc.status, body: tc.body} }
		_, err := gh.client(t, nil).Create(context.Background(), "o/r", provider.Issue{Title: "t"})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Permanent != tc.permanent || apiErr.Stage != StageCreate {
			t.Errorf("%s: err=%v", tc.name, err)
		}
	}
	for _, status := range []int{400, 422} {
		gh := newFakeGitHub(t, newClock())
		gh.tokenHook = func(int) *fakeResponse { return &fakeResponse{status: status, body: validation} }
		_, err := gh.client(t, nil).Create(context.Background(), "o/r", provider.Issue{Title: "t"})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Permanent || apiErr.Stage != StageToken {
			t.Errorf("token %d: err=%v", status, err)
		}
		gh = newFakeGitHub(t, newClock())
		gh.listHook = func(int) *fakeResponse { return &fakeResponse{status: status, body: validation} }
		_, _, err = gh.client(t, nil).FindByMarker(context.Background(), "o/r", testRef, newClock().Now())
		if !errors.As(err, &apiErr) || apiErr.Permanent || apiErr.Stage != StageSearch {
			t.Errorf("search %d: err=%v", status, err)
		}
	}
	_, err := newFakeGitHub(t, newClock()).client(t, nil).Create(context.Background(), "../x", provider.Issue{Title: "t"})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || !apiErr.Permanent {
		t.Fatalf("invalid repo not permanent: %v", err)
	}
}

func TestCapabilitiesCapBody(t *testing.T) {
	caps := newFakeGitHub(t, newClock()).client(t, nil).Capabilities()
	if !caps.Labels || caps.Private || caps.MaxBody != 65536 {
		t.Fatalf("%+v", caps)
	}
}
