package issue

import (
	"errors"
	"testing"

	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/providertest"
)

func TestTargets(t *testing.T) {
	c := newClock()
	gh := providertest.New("github", c.Now)
	wiki := providertest.New("wiki", c.Now)
	wiki.Caps.Private = true
	reg, err := provider.NewRegistry(gh, wiki)
	if err != nil {
		t.Fatal(err)
	}
	tg := func(p, path string) provider.Target { return provider.Target{Provider: p, Path: path} }
	ts, err := NewTargets(reg,
		[]provider.Target{tg("github", "IUCLabs/argocd-apps"), tg("github", "IUCLabs/puppet-prod"), tg("wiki", "sre/incidents"), tg("gitlab", "o/r")},
		[]provider.Target{tg("github", "iuclabs/PUPPET-PROD")})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in   provider.Target
		want provider.Target
		err  error
	}{
		{tg("github", "IUCLabs/argocd-apps"), tg("github", "IUCLabs/argocd-apps"), nil},
		{tg("github", "iuclabs/ARGOCD-APPS"), tg("github", "IUCLabs/argocd-apps"), nil},
		{tg("wiki", "sre/incidents"), tg("wiki", "sre/incidents"), nil},
		{tg("github", "IUCLabs/golib"), provider.Target{}, ErrNotAllowed},
		{tg("wiki", "nopath"), provider.Target{}, ErrInvalidTarget},
		{tg("gitlab", "o/r"), provider.Target{}, ErrUnknownProvider},
	} {
		got, p, err := ts.Resolve(c.in)
		if got != c.want || !errors.Is(err, c.err) || (err == nil && p.Name() != c.in.Provider) {
			t.Errorf("Resolve(%v) = %v, %v; want %v, %v", c.in, got, err, c.want, c.err)
		}
	}
	for target, want := range map[provider.Target]bool{
		tg("github", "IUCLabs/puppet-prod"): true,
		tg("github", "IUCLabs/argocd-apps"): false,
		tg("wiki", "sre/incidents"):         true,
	} {
		if ts.Private(target) != want {
			t.Errorf("Private(%v) != %v", target, want)
		}
	}
	if _, err := NewTargets(reg, []provider.Target{tg("wiki", "noslash")}, nil); err == nil {
		t.Fatal("an allowed target its provider rejects was accepted")
	}
}
