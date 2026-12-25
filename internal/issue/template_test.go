package issue

import (
	"strings"
	"testing"
)

const testRef = "iss-0123456789abcdef"

func TestRenderBodyLayout(t *testing.T) {
	got := RenderBody(testRef, []Section{
		{Text: "**Severity:** high"},
		{Heading: "Problem", Text: "It broke."},
		{Heading: "Reproduce", Items: []string{"one", "two"}, Ordered: true},
		{Heading: "Acceptance", Items: []string{"works"}, Tasks: true},
		{Heading: "Proposal", Items: []string{"do it"}},
		{Heading: "Evidence", Items: []string{"log ``` line", "@someone <b>"}, Code: true},
	})
	want := Marker(testRef) + "\n" +
		"\n**Severity:** high\n" +
		"\n## Problem\n\nIt broke.\n" +
		"\n## Reproduce\n\n1. one\n2. two\n" +
		"\n## Acceptance\n\n- [ ] works\n" +
		"\n## Proposal\n\n- do it\n" +
		"\n## Evidence\n\n````text\nlog ``` line\n````\n\n```text\n@someone <b>\n```\n"
	if got != want {
		t.Fatalf("body:\n%s\nwant:\n%s", got, want)
	}
	if !strings.HasPrefix(got, "<!-- sre-incident:"+testRef+" -->\n") {
		t.Fatal("marker must open the body")
	}
}

func TestRefPatterns(t *testing.T) {
	for ref, want := range map[string][2]bool{
		"iss-0123456789abcdef":  {true, false},
		"inc-0123456789abcdef":  {false, true},
		"iss-0123456789ABCDEF":  {false, false},
		"iss-0123":              {false, false},
		"inc-0123456789abcdef0": {false, false},
	} {
		if RefRE.MatchString(ref) != want[0] || IncidentRefRE.MatchString(ref) != want[1] {
			t.Errorf("%q: ref=%v incident=%v", ref, RefRE.MatchString(ref), IncidentRefRE.MatchString(ref))
		}
	}
}
