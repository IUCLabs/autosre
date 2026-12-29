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
}

// pemLine is one line of a PEM body: base64, or an encrypted key's Proc-Type or DEK-Info header.
const pemLine = `(?:[A-Za-z0-9+/=]+|Proc-Type: ?[0-9A-Z,]+|DEK-Info: ?[A-Z0-9-]+,[0-9A-Fa-f]+)`

// pemSpace is whitespace or a JSON-escaped line break between PEM lines.
const pemSpace = `(?:\s|\\[nr])*`

// privateKey takes a whole BEGIN to END block whose body is only PEM content; without an END, or with anything else inside,
// it takes the header and the PEM lines that follow it, each ended by a line break, plus a last base64 run at the end of the
// text, so a bare header cannot hide the prose after it.
var privateKey = `-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:` +
	`(?:` + pemSpace + pemLine + `)*` + pemSpace + `-----END [A-Z0-9 ]*PRIVATE KEY-----` +
	`|(?:` + pemSpace + pemLine + `[ \t\r]*(?:\n|(?:\\r)?\\n))*(?:` + pemSpace + `(?:[A-Za-z0-9+/=]+)?\z)?)`

// escLeft is a JSON-escaped line break or tab, or an ANSI colour code, which ends in a letter and so hides a word boundary.
const escLeft = `\\[nrt]|\x1b\[[0-9;]*m`

// quote is a quote, bare or JSON-escaped, around a key or its value.
const quote = `(?:\\?["'])?`

// patterns run in order; a private key block goes first so the keys inside it count once. Distinctive prefixes match
// anywhere, so a token glued to an escape, a colour code or an underscore is still caught.
var patterns = []pattern{
	{KindPrivateKey, regexp.MustCompile(privateKey), 0},
	{KindAnthropic, regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{8,}`), 0},
	{KindBearer, regexp.MustCompile(`(?i)((?:\b|` + escLeft + `)bearer\s+)[A-Za-z0-9._~+/=-]{16,}`), 1},
	{KindJWT, regexp.MustCompile(`eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*`), 0},
	{KindVault, regexp.MustCompile(`hv[sbr]\.[A-Za-z0-9_-]{20,}`), 0},
	{KindVault, regexp.MustCompile(`(?i)((?:VAULT_TOKEN` + quote + `\s*[:=]|\bX-Vault-Token\s*:)\s*` + quote + `)[sb]\.[A-Za-z0-9]{24,}`), 1},
	{KindGitHub, regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`), 0},
	{KindAWS, regexp.MustCompile(`(^|[^A-Za-z0-9]|` + escLeft + `)(?:AKIA|ASIA)[0-9A-Z]{16}\b`), 1},
	{KindAWSSecret, regexp.MustCompile(`(?i)((?:aws_)?secret_?access_?key` + quote + `\s*[:=]\s*` + quote + `)[A-Za-z0-9/+=]{40,}`), 1},
}

// Marker is what a credential of kind is replaced with.
func Marker(kind string) string { return "[redacted:" + kind + "]" }

// Secrets replaces every credential in s with its marker and returns how many it replaced.
func Secrets(s string) (string, int) {
	n := 0
	for _, p := range patterns {
		s = p.re.ReplaceAllStringFunc(s, func(m string) string {
			n++
			prefix := ""
			if p.keep > 0 {
				prefix = p.re.FindStringSubmatch(m)[p.keep]
			}
			return prefix + Marker(p.kind)
		})
	}
	return s, n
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
	b.Grow(len(s))
	for _, r := range s {
		if Hidden(r) {
			fmt.Fprintf(&b, `\u{%04X}`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Text redacts credentials, then escapes hidden characters, and returns how many credentials it replaced.
func Text(s string) (string, int) {
	s, n := Secrets(s)
	return Escape(s), n
}
