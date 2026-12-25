// Package auth maps API bearer tokens to actors, each with an actor class
// that triage rules and the audit trail are keyed on.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// Class is who an actor is: autosre itself, an LLM persona or a person.
type Class string

const (
	ClassSystem Class = "system"
	ClassLLM    Class = "llm"
	ClassHuman  Class = "human"
)

// Actor is an authenticated caller.
type Actor struct {
	Name  string
	Class Class
	// Approver may set will_fix and wont_fix; only a human may hold it.
	Approver bool
}

// System is autosre acting on its own, as in the incident processor.
var System = Actor{Name: "autosre", Class: ClassSystem}

// MinTokenLen rejects guessable tokens.
const MinTokenLen = 16

// NameRE is the shape of an actor name, so it can be an environment variable suffix and an audit value.
var NameRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// ParseClass accepts the classes an API token may carry; system is autosre's alone.
func ParseClass(s string) (Class, error) {
	switch c := Class(s); c {
	case ClassLLM, ClassHuman:
		return c, nil
	}
	return "", fmt.Errorf("actor class must be human or llm, got %q", s)
}

// Validate checks an API actor's name, class and approver flag.
func (a Actor) Validate() error {
	if !NameRE.MatchString(a.Name) {
		return fmt.Errorf("actor name %q must be 1 to 32 of a-z 0-9 - starting with a letter", a.Name)
	}
	if a.Name == System.Name {
		return fmt.Errorf("actor name %q is reserved", a.Name)
	}
	if _, err := ParseClass(string(a.Class)); err != nil {
		return err
	}
	if a.Approver && a.Class != ClassHuman {
		return fmt.Errorf("actor %s: only a human may be an approver", a.Name)
	}
	return nil
}

type entry struct {
	sum   [sha256.Size]byte
	actor Actor
}

// Tokens authenticates bearer tokens against a fixed set of actors.
type Tokens struct {
	entries []entry
}

// NewTokens builds the set from token to actor; every token must be long enough and every actor valid.
func NewTokens(m map[string]Actor) (*Tokens, error) {
	t := &Tokens{}
	names := map[string]bool{}
	for tok, a := range m {
		if len(tok) < MinTokenLen {
			return nil, fmt.Errorf("token for actor %s is shorter than %d characters", a.Name, MinTokenLen)
		}
		if err := a.Validate(); err != nil {
			return nil, err
		}
		if names[a.Name] {
			return nil, fmt.Errorf("actor %s has more than one token", a.Name)
		}
		names[a.Name] = true
		t.entries = append(t.entries, entry{sum: sha256.Sum256([]byte(tok)), actor: a})
	}
	return t, nil
}

// Len is how many actors hold a token.
func (t *Tokens) Len() int {
	if t == nil {
		return 0
	}
	return len(t.entries)
}

// Lookup compares against every token so the time taken does not say which one nearly matched.
func (t *Tokens) Lookup(token string) (Actor, bool) {
	if t == nil || token == "" {
		return Actor{}, false
	}
	sum := sha256.Sum256([]byte(token))
	var found Actor
	ok := 0
	for _, e := range t.entries {
		if subtle.ConstantTimeCompare(sum[:], e.sum[:]) == 1 {
			found, ok = e.actor, 1
		}
	}
	return found, ok == 1
}

// FromRequest authenticates the request's bearer token.
func (t *Tokens) FromRequest(r *http.Request) (Actor, bool) {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return Actor{}, false
	}
	return t.Lookup(strings.TrimSpace(got))
}
