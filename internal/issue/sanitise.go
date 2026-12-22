package issue

import (
	"net"
	"regexp"
	"strings"
)

// Scrub rules, returned to callers so they can fix the field; the matched text is never echoed.
const (
	RuleURL      = "url"
	RuleEmail    = "email"
	RuleMention  = "mention"
	RuleIP       = "ip_address"
	RuleHostname = "hostname"
	RuleToken    = "token"
	RuleHTML     = "html"
	RuleIssueRef = "issue_reference"
)

// lookalikes fold characters that render as a dot or hide inside a word, so obfuscated hosts are still caught.
var lookalikes = strings.NewReplacer(
	"\u3002", ".", "\uff0e", ".", "\uff61", ".", "\u2024", ".", "\u2027", ".",
	"[.]", ".", "(.)", ".", "{.}", ".", "[dot]", ".", "(dot)", ".",
	"\u200b", "", "\u200c", "", "\u200d", "", "\u2060", "", "\ufeff", "", "\u00ad", "",
	"\uff20", "@", "\uff1a", ":", "\uff0f", "/",
)

type rule struct {
	name string
	re   *regexp.Regexp
}

// rules run in order on folded, lower-cased text; email precedes mention so an address reports as an email.
var rules = []rule{
	{RuleURL, regexp.MustCompile(`[a-z][a-z0-9+.-]*:/+[^\s]|\bwww\.|\bhxxps?\b|\bmailto:`)},
	{RuleEmail, regexp.MustCompile(`[a-z0-9._%+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*`)},
	{RuleMention, regexp.MustCompile(`(^|[^a-z0-9_])@[a-z0-9]`)},
	{RuleToken, regexp.MustCompile(`\bgh[pousr]_[a-z0-9]{16,}|\bgithub_pat_|\beyj[a-z0-9_-]{6,}\.[a-z0-9_-]{6,}\.|\bxox[abprs]-|\bakia[0-9a-z]{16}\b|-----begin [a-z ]*private key|\b[0-9a-f]{32,}\b|[a-z0-9+/_-]{40,}`)},
	{RuleIP, regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)},
	{RuleHTML, regexp.MustCompile(`<[a-z!/?]`)},
	{RuleIssueRef, regexp.MustCompile(`#\d|\bgh-\d`)},
}

var (
	v6RunRE    = regexp.MustCompile(`[0-9a-f:.%]*:[0-9a-f:.%]*:[0-9a-f:.%]*`)
	dottedName = regexp.MustCompile(`[a-z0-9_-]+(\.[a-z0-9_-]+)+`)
)

// Scrub is the deterministic public-text check: it returns the first rule s breaks, or "" when s may go to a public target.
// It fails closed: prose that merely looks like a host, such as a file name, is refused too.
func Scrub(s string) string {
	t := strings.ToLower(lookalikes.Replace(s))
	for _, r := range rules {
		if r.re.MatchString(t) {
			return r.name
		}
	}
	for _, loc := range v6RunRE.FindAllStringIndex(t, -1) {
		if hasV6(t[loc[0]:loc[1]], loc[0] > 0 && isWord(t[loc[0]-1]), loc[1] < len(t) && isWord(t[loc[1]])) {
			return RuleIP
		}
	}
	for _, m := range dottedName.FindAllString(t, -1) {
		if hostLike(m) {
			return RuleHostname
		}
	}
	return ""
}

// maxV6 is the longest IPv6 text with a zone: eight groups or six and an IPv4 tail, plus a short zone.
const maxV6 = 64

func isWord(b byte) bool { return b == '_' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' }

// hasV6 tries every span of run that starts and ends at a separator, so stray colons, dots and zones around an address do not hide it.
// A span with no digit, such as dead::beef, counts only as a whole word, so std::vector and cafe::bar pass.
func hasV6(run string, wordBefore, wordAfter bool) bool {
	var cuts []int
	for i := 0; i <= len(run); i++ {
		if i == 0 || i == len(run) || strings.IndexByte(":.%", run[i]) >= 0 || strings.IndexByte(":.%", run[i-1]) >= 0 {
			cuts = append(cuts, i)
		}
	}
	for a, i := range cuts {
		for _, j := range cuts[a+1:] {
			if j-i > maxV6 {
				break
			}
			ip, _, _ := strings.Cut(run[i:j], "%")
			if strings.Count(ip, ":") < 2 || net.ParseIP(ip) == nil {
				continue
			}
			if strings.ContainsAny(ip, "0123456789") || lettersOnlyV6(ip, i == 0 && wordBefore, j == len(run) && wordAfter) {
				return true
			}
		}
	}
	return false
}

func lettersOnlyV6(ip string, wordBefore, wordAfter bool) bool {
	return !wordBefore && !wordAfter && ip[0] != ':' && ip[len(ip)-1] != ':'
}

// hostLike accepts decimals and versions (1.5, v1.2.3) and abbreviations (e.g, i.e) but nothing ending in a word of two or more letters.
func hostLike(name string) bool {
	labels := strings.Split(name, ".")
	last := labels[len(labels)-1]
	if len(last) < 2 {
		return false
	}
	return strings.ContainsFunc(last, func(r rune) bool { return r < '0' || r > '9' })
}

// ForgesMarker reports whether s could pass for a hidden marker, which would let one issue be adopted as another's.
func ForgesMarker(s string) bool {
	l := strings.ToLower(lookalikes.Replace(s))
	return strings.Contains(l, "<!--") || strings.Contains(l, "-->") || strings.Contains(l, MarkerPrefix)
}
