// Package auth maps API bearer tokens to actors, each with an actor class
// that triage rules and the audit trail are keyed on.
package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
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
	// ClassDelegate is a service acting for people, such as the wiki: it reads and writes only as a verified user.
	ClassDelegate Class = "delegate"
)

// UserTokenHeader carries the person's OIDC ID token on a delegate's request.
const UserTokenHeader = "X-Autosre-User-Token"

// Authentication failures; handlers map them to 401, 403 and 503.
var (
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrUnavailable  = errors.New("identity provider unavailable")
)

// UserVerifier turns a verified user token into a human actor; its errors wrap ErrForbidden or ErrUnavailable, anything else is an invalid token.
type UserVerifier interface {
	Verify(ctx context.Context, rawIDToken string) (Actor, error)
}

// Actor is an authenticated caller.
type Actor struct {
	Name  string
	Class Class
	// Approver may set will_fix and wont_fix; only a human may hold it.
	Approver bool
	// Via names the delegate a human acted through; empty for direct callers.
	Via string
	// Subject is the OIDC sub of a human acting through a delegate.
	Subject string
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
	case ClassLLM, ClassHuman, ClassDelegate:
		return c, nil
	}
	return "", fmt.Errorf("actor class must be human, llm or delegate, got %q", s)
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
	if a.Via != "" || a.Subject != "" {
		return fmt.Errorf("actor %s: a configured actor has no via or subject", a.Name)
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
	entries  []entry
	users    UserVerifier
	reserved []string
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

// SetUserVerifier lets delegates read and write on behalf of a verified user; call it before serving. A user whose name matches
// a token's actor, autosre or any reserved name is refused, so a delegated call cannot be audited as a static actor.
func (t *Tokens) SetUserVerifier(v UserVerifier, reserved ...string) {
	t.users = v
	t.reserved = append([]string{System.Name}, reserved...)
	for _, e := range t.entries {
		t.reserved = append(t.reserved, e.actor.Name)
	}
}

func (t *Tokens) isReserved(name string) bool {
	for _, r := range t.reserved {
		if strings.EqualFold(r, name) {
			return true
		}
	}
	return false
}

func (t *Tokens) bearer(r *http.Request) (Actor, bool) {
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return Actor{}, false
	}
	return t.Lookup(strings.TrimSpace(got))
}

// ForRead authenticates a read: a delegate must carry a user token from a permitted user, verified as for a write, and
// reads as that person; without one it is refused, so the delegate's token alone reads nothing.
func (t *Tokens) ForRead(r *http.Request) (Actor, error) {
	return t.authenticate(r, ErrUnauthorized, "read")
}

// ForWrite authenticates a state-changing request: a delegate must carry a user token, which becomes the actor; other callers' user token headers are ignored.
func (t *Tokens) ForWrite(r *http.Request) (Actor, error) {
	return t.authenticate(r, ErrForbidden, "write")
}

// authenticate resolves the bearer and, for a delegate, the user it acts for; missing is the error for a delegate without a user token.
func (t *Tokens) authenticate(r *http.Request, missing error, verb string) (Actor, error) {
	a, ok := t.bearer(r)
	if !ok {
		return Actor{}, ErrUnauthorized
	}
	if a.Class != ClassDelegate {
		return a, nil
	}
	raw := strings.TrimSpace(r.Header.Get(UserTokenHeader))
	if raw == "" || t.users == nil {
		return Actor{}, fmt.Errorf("%w: delegate %s needs a user token to %s", missing, a.Name, verb)
	}
	u, err := t.users.Verify(r.Context(), raw)
	switch {
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrUnavailable):
		return Actor{}, err
	case err != nil:
		return Actor{}, fmt.Errorf("%w: %w", ErrUnauthorized, err)
	case u.Class != ClassHuman:
		return Actor{}, fmt.Errorf("%w: user token did not yield a human", ErrForbidden)
	case u.Subject == "":
		return Actor{}, fmt.Errorf("%w: user token has no subject", ErrUnauthorized)
	case t.isReserved(u.Name):
		return Actor{}, fmt.Errorf("%w: user name %q is a configured actor's", ErrForbidden, u.Name)
	}
	u.Via = a.Name
	return u, nil
}
