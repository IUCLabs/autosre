package auth

import (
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

func TestFromRequest(t *testing.T) {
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
		got, ok := tok.FromRequest(r)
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
		"short token":       {"short": {Name: "ben", Class: ClassHuman}},
		"bad name":          {benTok: {Name: "Ben!", Class: ClassHuman}},
		"reserved name":     {benTok: {Name: "autosre", Class: ClassHuman}},
		"system class":      {benTok: {Name: "ben", Class: ClassSystem}},
		"unknown class":     {benTok: {Name: "ben", Class: "robot"}},
		"llm approver":      {llmTok: {Name: "investigator", Class: ClassLLM, Approver: true}},
		"one actor, two ok": {benTok: {Name: "ben", Class: ClassHuman}, llmTok: {Name: "ben", Class: ClassHuman}},
	} {
		if _, err := NewTokens(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if tok := tokens(t); tok.Len() != 2 {
		t.Fatalf("len = %d", tok.Len())
	}
}
