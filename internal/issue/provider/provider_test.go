package provider_test

import (
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/issue/provider"
	"github.com/IUCLabs/autosre/internal/issue/provider/providertest"
)

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]string{
		"github:IUCLabs/autosre": "github:IUCLabs/autosre",
		" IUCLabs/autosre ":      "github:IUCLabs/autosre",
		"wiki:sre/incidents":     "wiki:sre/incidents",
		"GitHub:o/r":             "",
		"github:":                "",
		"github:/o/r":            "",
		"github:o/r/":            "",
		"github:o//r":            "",
		"github:o/../r":          "",
		"https://github.com/o/r": "",
		"github:o r":             "",
		"":                       "",
	} {
		got, err := provider.ParseTarget(in)
		if want == "" {
			if err == nil {
				t.Errorf("ParseTarget(%q) = %v, want error", in, got)
			}
			continue
		}
		if err != nil || got.String() != want {
			t.Errorf("ParseTarget(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
}

func TestRegistry(t *testing.T) {
	now := time.Now
	reg, err := provider.NewRegistry(providertest.New("wiki", now), providertest.New("github", now))
	if err != nil {
		t.Fatal(err)
	}
	if reg.Len() != 2 || reg.Names()[0] != "github" {
		t.Fatalf("names = %v", reg.Names())
	}
	if p, ok := reg.Get("wiki"); !ok || p.Name() != "wiki" {
		t.Fatal("wiki not found")
	}
	if _, ok := reg.Get("gitlab"); ok {
		t.Fatal("unregistered provider found")
	}
	if _, err := provider.NewRegistry(providertest.New("github", now), providertest.New("github", now)); err == nil {
		t.Fatal("duplicate provider accepted")
	}
	if _, err := provider.NewRegistry(providertest.New("Bad Name", now)); err == nil {
		t.Fatal("malformed name accepted")
	}
}

func TestMarker(t *testing.T) {
	if got := provider.Marker("iss-0123456789abcdef"); got != "<!-- sre-incident:iss-0123456789abcdef -->" {
		t.Fatalf("marker = %q", got)
	}
}
