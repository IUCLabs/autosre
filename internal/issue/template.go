// Package issue writes sanitised issues from a fixed layout through pluggable
// providers; the issue API is the only producer of issue rows.
package issue

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/IUCLabs/autosre/internal/issue/provider"
)

// MarkerPrefix opens the hidden marker; the name is neutral because issues may land in public repos.
const MarkerPrefix = provider.MarkerPrefix

var (
	// RefRE matches an issue reference.
	RefRE = regexp.MustCompile(`^iss-[0-9a-f]{16}$`)
	// LinkRefRE matches what an issue may link to: an incident or another issue.
	LinkRefRE = regexp.MustCompile(`^(inc|iss)-[0-9a-f]{16}$`)
)

// Marker is the hidden HTML comment that ties an issue to its reference.
func Marker(ref string) string { return provider.Marker(ref) }

// Section is one block of an issue body; at most one of Text and Items is set.
type Section struct {
	Heading string
	Text    string
	Items   []string
	Ordered bool
	Tasks   bool
	// Code puts each item in its own fenced block, so markup and mentions in it stay inert.
	Code bool
}

// RenderBody is the one markdown layout every issue uses: the marker, then the sections in order.
func RenderBody(ref string, sections []Section) string {
	var b strings.Builder
	b.WriteString(Marker(ref) + "\n")
	for _, s := range sections {
		b.WriteString("\n")
		if s.Heading != "" {
			b.WriteString("## " + s.Heading + "\n\n")
		}
		if s.Text != "" {
			b.WriteString(s.Text + "\n")
			continue
		}
		writeItems(&b, s)
	}
	return b.String()
}

func writeItems(b *strings.Builder, s Section) {
	for j, it := range s.Items {
		switch {
		case s.Code:
			if j > 0 {
				b.WriteString("\n")
			}
			f := fence(it)
			b.WriteString(f + "text\n" + it + "\n" + f + "\n")
		case s.Ordered:
			fmt.Fprintf(b, "%d. %s\n", j+1, it)
		case s.Tasks:
			b.WriteString("- [ ] " + it + "\n")
		default:
			b.WriteString("- " + it + "\n")
		}
	}
}

// fence is longer than any backtick run in s, so s cannot close it.
func fence(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}
