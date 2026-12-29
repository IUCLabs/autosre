// Package redact makes private text safe to store and show: it replaces credentials with [redacted:<kind>] markers
// and escapes control, format and bidi characters visibly. Unlike the public issue scrub it keeps hosts, addresses and
// URLs, so the text stays readable for the people allowed to see it.
package redact

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Kinds of credential a marker names.
const (
	KindAnthropic  = "anthropic_key"
	KindBearer     = "bearer"
	KindJWT        = "jwt"
	KindVault      = "vault_token"
	KindGitHub     = "github_token"
	KindAWS        = "aws_access_key_id"
	KindAWSSecret  = "aws_secret_access_key"
	KindPrivateKey = "private_key"
)

type pattern struct {
	kind string
	re   *regexp.Regexp
	// keep is the submatch left in front of the marker, so "Bearer " still reads as an auth header.
	keep int
	// ok, when set, must accept the matched value, the part after keep, or the match is left alone.
	ok func(string) bool
	// edge requires the match not to run on into a letter or digit.
	edge bool
}

// escLeft is a JSON-escaped line break or tab, or an ANSI colour code, which ends in a letter and so hides a word boundary.
const escLeft = `\\[nrt]|\x1b\[[0-9;]*m`

// quote is a quote, bare or JSON-escaped, around a key or its value.
const quote = `(?:\\?["'])?`

// patterns run in order, before private keys, so a token next to a key body is redacted whole. Distinctive prefixes
// match anywhere, so a token glued to an escape, a colour code or an underscore is still caught.
var patterns = []pattern{
	{kind: KindAnthropic, re: regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`)},
	{kind: KindBearer, re: regexp.MustCompile(`(?i)((?:\b|` + escLeft + `)bearer\s+)[A-Za-z0-9._~+/=-]{16,}`), keep: 1, ok: credentialLike},
	{kind: KindJWT, re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*`)},
	{kind: KindVault, re: regexp.MustCompile(`hv[sbr]\.[A-Za-z0-9_-]{20,}`)},
	{kind: KindVault, re: regexp.MustCompile(`(?i)((?:VAULT_TOKEN` + quote + `\s*[:=]|\bX-Vault-Token\s*:)\s*` + quote + `)[sb]\.[A-Za-z0-9]{24,}`), keep: 1},
	{kind: KindGitHub, re: regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`)},
	{kind: KindAWS, re: regexp.MustCompile(`(^|[^A-Za-z0-9]|` + escLeft + `)(?:AKIA|ASIA)[0-9A-Z]{16}`), keep: 1, edge: true},
	{kind: KindAWSSecret, re: regexp.MustCompile(`(?i)((?:aws_)?secret_?access_?key` + quote + `\s*[:=]\s*` + quote + `)[A-Za-z0-9/+=]{40,}`), keep: 1},
}

// credentialLike tells a bearer token from a word: it has a digit, or punctuation and both cases.
func credentialLike(v string) bool {
	if strings.ContainsAny(v, "0123456789") {
		return true
	}
	return strings.ContainsAny(v, "._=-") && strings.ToLower(v) != v && strings.ToUpper(v) != v
}

func alnum(c byte) bool { return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' }

func (p pattern) replace(s string, n *int) string {
	ms := p.re.FindAllStringSubmatchIndex(s, -1)
	if ms == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range ms {
		from := m[0]
		if p.keep > 0 && m[2*p.keep+1] >= 0 {
			from = m[2*p.keep+1]
		}
		if p.ok != nil && !p.ok(s[from:m[1]]) || p.edge && m[1] < len(s) && alnum(s[m[1]]) {
			continue
		}
		b.WriteString(s[last:from])
		b.WriteString(Marker(p.kind))
		last = m[1]
		*n++
	}
	b.WriteString(s[last:])
	return b.String()
}

// A private key is found by its armor markers, not by guessing where its body ends: the BEGIN and END markers are
// replaced, and between them only key-like base64 runs are, wherever they sit on a line, so prefixes such as line numbers,
// quote marks, timestamps or colour codes stay readable and prose after a fake header stays visible.
var (
	pemBegin = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	pemEnd   = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----`)
	// pemToken is an escape, kept as a separator so its letter never joins a run, or a base64 run, with JSON-escaped slashes.
	pemToken = regexp.MustCompile(`\\+[nrt]|\x1b\[[0-9;]*[A-Za-z]|(?:[A-Za-z0-9+/=]|\\+/)+`)
	pemRuns  = regexp.MustCompile(`\[redacted:private_key\](?:(?:\s|\\+[nrt])*\[redacted:private_key\])+`)
)

const (
	// pemSearch is how far after a BEGIN marker its END marker is looked for.
	pemSearch = 64 << 10
	// pemLines and pemBytes bound the body after a BEGIN marker with no END marker.
	pemLines = 100
	pemBytes = 16 << 10
)

// keyLike reports whether a base64 run in a key body is key material: 40 or more characters, 16 or more with a digit or
// "+", or a "="-padded last line.
func keyLike(t string) bool {
	return len(t) >= 40 || len(t) >= 16 && strings.ContainsAny(t, "0123456789+") || len(t) >= 4 && strings.HasSuffix(t, "=")
}

// lineCut returns where the pemLines-th line break after start falls, or limit; a break is a newline or an escaped \n.
func lineCut(s string, start, limit int) int {
	lines := 0
	for i := start; i < limit; i++ {
		switch s[i] {
		case '\n':
		case '\\':
			for i < limit && s[i] == '\\' {
				i++
			}
			if i >= limit || s[i] != 'n' {
				i--
				continue
			}
		default:
			continue
		}
		if lines++; lines == pemLines {
			return i + 1
		}
	}
	return limit
}

func keyBody(body string) string {
	return pemToken.ReplaceAllStringFunc(body, func(t string) string {
		if t[0] == '\x1b' || t[0] == '\\' && !strings.Contains(t, "/") || !keyLike(t) {
			return t
		}
		return Marker(KindPrivateKey)
	})
}

// privateKeys redacts each private key, counting one per BEGIN marker; markers left only whitespace apart merge into one.
func privateKeys(s string, n *int) string {
	begins := pemBegin.FindAllStringIndex(s, -1)
	if begins == nil {
		return s
	}
	ends := pemEnd.FindAllStringIndex(s, -1)
	var b strings.Builder
	last, e := 0, 0
	for i, bg := range begins {
		start, next := bg[1], len(s)
		if i+1 < len(begins) {
			next = begins[i+1][0]
		}
		for e < len(ends) && ends[e][0] < start {
			e++
		}
		region := Marker(KindPrivateKey)
		resume := 0
		if e < len(ends) && ends[e][1] <= min(next, start+pemSearch) {
			region += keyBody(s[start:ends[e][0]]) + Marker(KindPrivateKey)
			resume = ends[e][1]
		} else {
			resume = lineCut(s, start, min(next, start+pemBytes))
			region += keyBody(s[start:resume])
		}
		b.WriteString(s[last:bg[0]])
		b.WriteString(pemRuns.ReplaceAllString(region, Marker(KindPrivateKey)))
		last = resume
		*n++
	}
	b.WriteString(s[last:])
	return b.String()
}

// Marker is what a credential of kind is replaced with.
func Marker(kind string) string { return "[redacted:" + kind + "]" }

// Secrets replaces every credential in s with its marker and returns how many it replaced; a private key counts once.
func Secrets(s string) (string, int) {
	n := 0
	for _, p := range patterns {
		s = p.replace(s, &n)
	}
	return privateKeys(s, &n), n
}

// Hidden reports whether r would be invisible or reorder text when shown: controls other than newline and tab,
// format characters (bidi overrides, zero-width joiners, tags), line and paragraph separators, and invalid bytes.
func Hidden(r rune) bool {
	if r == '\n' || r == '\t' {
		return false
	}
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) || r == utf8.RuneError
}

// Escape writes each hidden character as \u{XXXX} so it shows where it was instead of acting or vanishing.
func Escape(s string) string {
	if strings.IndexFunc(s, Hidden) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(escapedLen(s))
	for _, r := range s {
		if Hidden(r) {
			fmt.Fprintf(&b, `\u{%04X}`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// escapedLen is Escape's output size, so the builder is sized once rather than regrown as escapes widen the text.
func escapedLen(s string) int {
	n := len(s)
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		i += w
		if !Hidden(r) {
			continue
		}
		digits := 4
		for v := r >> 16; v > 0; v >>= 4 {
			digits++
		}
		n += len(`\u{}`) + digits - w
	}
	return n
}

// Text redacts credentials, then escapes hidden characters, and returns how many credentials it replaced.
func Text(s string) (string, int) {
	s, n := Secrets(s)
	return Escape(s), n
}
