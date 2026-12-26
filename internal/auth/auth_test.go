package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
)

const (
	benTok = "0123456789abcdef-ben"
	llmTok = "0123456789abcdef-llm"
)

func tokens(t *testing.T) *Tokens {
	t.Helper()
	tok, err := NewTokens(map[string]Actor{
		benTok: {Name: "ben", Class: ClassHuman, Approver: true},
		llmTok: {Name: "investigator", Class: ClassLLM},
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestBearer(t *testing.T) {
	tok := tokens(t)
	for name, c := range map[string]struct {
		header string
		want   Actor
		ok     bool
	}{
		"human":        {"Bearer " + benTok, Actor{Name: "ben", Class: ClassHuman, Approver: true}, true},
		"llm":          {"Bearer " + llmTok, Actor{Name: "investigator", Class: ClassLLM}, true},
		"padded":       {"Bearer  " + llmTok + " ", Actor{Name: "investigator", Class: ClassLLM}, true},
		"missing":      {"", Actor{}, false},
		"wrong scheme": {"Basic " + benTok, Actor{}, false},
		"wrong token":  {"Bearer " + benTok + "x", Actor{}, false},
		"prefix":       {"Bearer " + benTok[:8], Actor{}, false},
		"empty bearer": {"Bearer ", Actor{}, false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		if c.header != "" {
			r.Header.Set("Authorization", c.header)
		}
		got, ok := tok.bearer(r)
		if ok != c.ok || got != c.want {
			t.Errorf("%s: got %+v %v, want %+v %v", name, got, ok, c.want, c.ok)
		}
	}
	var none *Tokens
	if _, ok := none.Lookup(benTok); ok || none.Len() != 0 {
		t.Fatal("nil tokens authenticated")
	}
}

func TestNewTokensValidates(t *testing.T) {
	for name, m := range map[string]map[string]Actor{
		"short token":        {"short": {Name: "ben", Class: ClassHuman}},
		"bad name":           {benTok: {Name: "Ben!", Class: ClassHuman}},
		"reserved name":      {benTok: {Name: "autosre", Class: ClassHuman}},
		"system class":       {benTok: {Name: "ben", Class: ClassSystem}},
		"unknown class":      {benTok: {Name: "ben", Class: "robot"}},
		"llm approver":       {llmTok: {Name: "investigator", Class: ClassLLM, Approver: true}},
		"delegate approver":  {wikiTok: {Name: "wiki", Class: ClassDelegate, Approver: true}},
		"configured via":     {benTok: {Name: "ben", Class: ClassHuman, Via: "wiki"}},
		"configured subject": {benTok: {Name: "ben", Class: ClassHuman, Subject: "s"}},
		"one actor, two ok":  {benTok: {Name: "ben", Class: ClassHuman}, llmTok: {Name: "ben", Class: ClassHuman}},
	} {
		if _, err := NewTokens(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if tok := tokens(t); tok.Len() != 2 {
		t.Fatalf("len = %d", tok.Len())
	}
}

const wikiTok = "0123456789abcdef-wiki"

type fakeUsers map[string]struct {
	a   Actor
	err error
}

func (f fakeUsers) Verify(_ context.Context, raw string) (Actor, error) {
	u, ok := f[raw]
	if !ok {
		return Actor{}, errors.New("bad signature")
	}
	return u.a, u.err
}

func delegateTokens(t *testing.T, users UserVerifier) *Tokens {
	t.Helper()
	tok, err := NewTokens(map[string]Actor{
		benTok:  {Name: "ben", Class: ClassHuman, Approver: true},
		llmTok:  {Name: "investigator", Class: ClassLLM},
		wikiTok: {Name: "wiki", Class: ClassDelegate},
	})
	if err != nil {
		t.Fatal(err)
	}
	if users != nil {
		tok.SetUserVerifier(users, "api", "offline-human")
	}
	return tok
}

func TestForWrite(t *testing.T) {
	users := fakeUsers{
		"alice-jwt":    {a: Actor{Name: "alice", Class: ClassHuman, Approver: true, Subject: "sub-alice"}},
		"ben-jwt":      {a: Actor{Name: "Ben", Class: ClassHuman, Approver: true, Subject: "sub-ben"}},
		"llm-name-jwt": {a: Actor{Name: "investigator", Class: ClassHuman, Subject: "sub-i"}},
		"api-jwt":      {a: Actor{Name: "api", Class: ClassHuman, Subject: "sub-api"}},
		"reserved-jwt": {a: Actor{Name: "offline-human", Class: ClassHuman, Subject: "sub-o"}},
		"system-jwt":   {a: Actor{Name: "autosre", Class: ClassHuman, Subject: "sub-s"}},
		"delegate-jwt": {a: Actor{Name: "wiki", Class: ClassHuman, Subject: "sub-w"}},
		"nosub-jwt":    {a: Actor{Name: "carol", Class: ClassHuman}},
		"outsider-jwt": {err: fmt.Errorf("%w: not in group", ErrForbidden)},
		"down-jwt":     {err: fmt.Errorf("%w: discovery", ErrUnavailable)},
		"llm-jwt":      {a: Actor{Name: "x", Class: ClassLLM}},
	}
	tok := delegateTokens(t, users)
	for name, c := range map[string]struct {
		bearer, user string
		want         Actor
		err          error
	}{
		"delegate with user":      {wikiTok, "alice-jwt", Actor{Name: "alice", Class: ClassHuman, Approver: true, Via: "wiki", Subject: "sub-alice"}, nil},
		"user named as human":     {wikiTok, "ben-jwt", Actor{}, ErrForbidden},
		"user named as llm":       {wikiTok, "llm-name-jwt", Actor{}, ErrForbidden},
		"user named api":          {wikiTok, "api-jwt", Actor{}, ErrForbidden},
		"user named reserved":     {wikiTok, "reserved-jwt", Actor{}, ErrForbidden},
		"user named autosre":      {wikiTok, "system-jwt", Actor{}, ErrForbidden},
		"user named as delegate":  {wikiTok, "delegate-jwt", Actor{}, ErrForbidden},
		"user without subject":    {wikiTok, "nosub-jwt", Actor{}, ErrUnauthorized},
		"delegate alone":          {wikiTok, "", Actor{}, ErrForbidden},
		"delegate forged user":    {wikiTok, "forged-jwt", Actor{}, ErrUnauthorized},
		"delegate outsider":       {wikiTok, "outsider-jwt", Actor{}, ErrForbidden},
		"delegate issuer down":    {wikiTok, "down-jwt", Actor{}, ErrUnavailable},
		"verifier yields non-hum": {wikiTok, "llm-jwt", Actor{}, ErrForbidden},
		"no bearer, user token":   {"", "alice-jwt", Actor{}, ErrUnauthorized},
		"human ignores header":    {benTok, "alice-jwt", Actor{Name: "ben", Class: ClassHuman, Approver: true}, nil},
		"llm ignores header":      {llmTok, "alice-jwt", Actor{Name: "investigator", Class: ClassLLM}, nil},
		"llm ignores bad header":  {llmTok, "forged-jwt", Actor{Name: "investigator", Class: ClassLLM}, nil},
	} {
		r := httptest.NewRequest("POST", "/", nil)
		if c.bearer != "" {
			r.Header.Set("Authorization", "Bearer "+c.bearer)
		}
		if c.user != "" {
			r.Header.Set(UserTokenHeader, c.user)
		}
		got, err := tok.ForWrite(r)
		if got != c.want || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: got %+v %v, want %+v %v", name, got, err, c.want, c.err)
		}
	}
}

func TestForRead(t *testing.T) {
	users := fakeUsers{
		"alice-jwt":    {a: Actor{Name: "alice", Class: ClassHuman, Subject: "sub-alice"}},
		"ben-jwt":      {a: Actor{Name: "Ben", Class: ClassHuman, Subject: "sub-ben"}},
		"nosub-jwt":    {a: Actor{Name: "carol", Class: ClassHuman}},
		"outsider-jwt": {err: fmt.Errorf("%w: not in group", ErrForbidden)},
		"down-jwt":     {err: fmt.Errorf("%w: discovery", ErrUnavailable)},
		"llm-jwt":      {a: Actor{Name: "x", Class: ClassLLM}},
	}
	tok := delegateTokens(t, users)
	for name, c := range map[string]struct {
		bearer, user string
		want         Actor
		err          error
	}{
		"delegate with user, no approver": {wikiTok, "alice-jwt", Actor{Name: "alice", Class: ClassHuman, Via: "wiki", Subject: "sub-alice"}, nil},
		"delegate alone":                  {wikiTok, "", Actor{}, ErrUnauthorized},
		"delegate blank user":             {wikiTok, "  ", Actor{}, ErrUnauthorized},
		"delegate forged user":            {wikiTok, "forged-jwt", Actor{}, ErrUnauthorized},
		"user without subject":            {wikiTok, "nosub-jwt", Actor{}, ErrUnauthorized},
		"delegate outsider":               {wikiTok, "outsider-jwt", Actor{}, ErrForbidden},
		"user named as human":             {wikiTok, "ben-jwt", Actor{}, ErrForbidden},
		"verifier yields non-hum":         {wikiTok, "llm-jwt", Actor{}, ErrForbidden},
		"delegate issuer down":            {wikiTok, "down-jwt", Actor{}, ErrUnavailable},
		"no bearer, user token":           {"", "alice-jwt", Actor{}, ErrUnauthorized},
		"human ignores header":            {benTok, "forged-jwt", Actor{Name: "ben", Class: ClassHuman, Approver: true}, nil},
		"llm alone":                       {llmTok, "", Actor{Name: "investigator", Class: ClassLLM}, nil},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		if c.bearer != "" {
			r.Header.Set("Authorization", "Bearer "+c.bearer)
		}
		if c.user != "" {
			r.Header.Set(UserTokenHeader, c.user)
		}
		got, err := tok.ForRead(r)
		if got != c.want || !errors.Is(err, c.err) || (c.err == nil) != (err == nil) {
			t.Errorf("%s: got %+v %v, want %+v %v", name, got, err, c.want, c.err)
		}
	}
}

func TestDelegateWithoutVerifierCannotRead(t *testing.T) {
	tok := delegateTokens(t, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+wikiTok)
	r.Header.Set(UserTokenHeader, "anything")
	if _, err := tok.ForRead(r); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("got %v", err)
	}
}

func TestDelegateWithoutVerifierCannotWrite(t *testing.T) {
	tok := delegateTokens(t, nil)
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Authorization", "Bearer "+wikiTok)
	r.Header.Set(UserTokenHeader, "anything")
	if _, err := tok.ForWrite(r); !errors.Is(err, ErrForbidden) {
		t.Fatalf("got %v", err)
	}
}
