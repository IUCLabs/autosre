package issue

import (
	"errors"
	"fmt"
	"strings"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// Target resolution errors; each is a 400 for an API caller, with no fallback to another target.
var (
	ErrUnknownProvider = errors.New("provider is not configured")
	ErrInvalidTarget   = errors.New("target is not valid for its provider")
	ErrNotAllowed      = errors.New("target is not in the allowlist")
)

// Targets is the provider-keyed allowlist and the set of private targets.
type Targets struct {
	reg     *provider.Registry
	allowed map[string]provider.Target
	private map[string]bool
}

func targetKey(t provider.Target) string { return strings.ToLower(t.String()) }

// NewTargets checks every target of a registered provider against it; targets of unregistered providers are kept out, so they resolve as unknown.
func NewTargets(reg *provider.Registry, allowed, private []provider.Target) (*Targets, error) {
	if reg == nil {
		return nil, errors.New("targets need a provider registry")
	}
	t := &Targets{reg: reg, allowed: map[string]provider.Target{}, private: map[string]bool{}}
	for _, a := range allowed {
		p, ok := reg.Get(a.Provider)
		if !ok {
			continue
		}
		path, err := p.ValidTarget(a.Path)
		if err != nil {
			return nil, fmt.Errorf("allowed target %s: %w", a, err)
		}
		c := provider.Target{Provider: a.Provider, Path: path}
		t.allowed[targetKey(c)] = c
	}
	for _, a := range private {
		t.private[targetKey(a)] = true
	}
	return t, nil
}

// Resolve returns the allowlisted spelling of target and its provider; the configured spelling keeps marker searches in one place.
func (t *Targets) Resolve(target provider.Target) (provider.Target, provider.Provider, error) {
	p, ok := t.reg.Get(target.Provider)
	if !ok {
		return provider.Target{}, nil, ErrUnknownProvider
	}
	path, err := p.ValidTarget(target.Path)
	if err != nil {
		return provider.Target{}, nil, ErrInvalidTarget
	}
	c, ok := t.allowed[targetKey(provider.Target{Provider: target.Provider, Path: path})]
	if !ok {
		return provider.Target{}, nil, ErrNotAllowed
	}
	return c, p, nil
}

// Private reports whether evidence may be written to target and whether its text skips the public scrub.
func (t *Targets) Private(target provider.Target) bool {
	if p, ok := t.reg.Get(target.Provider); ok && p.Capabilities().Private {
		return true
	}
	return t.private[targetKey(target)]
}
