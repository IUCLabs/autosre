package redact

import (
	"strings"
	"testing"
)

func TestSecretsRedactsEachKind(t *testing.T) {
	pem := "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nAKIAABCDEFGHIJKLMNOP\n-----END OPENSSH PRIVATE KEY-----"
	for name, c := range map[string]struct {
		in, want string
	}{
		"anthropic":           {"key=sk-ant-api03-AbCdEf_123-xyz done", "key=[redacted:anthropic_key] done"},
		"bearer":              {"Authorization: Bearer abcdef0123456789abcdef", "Authorization: Bearer [redacted:bearer]"},
		"bearer lower":        {"authorization: bearer   abcdef0123456789abcdef.x", "authorization: bearer   [redacted:bearer]"},
		"jwt":                 {"token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl here", "token [redacted:jwt] here"},
		"vault service":       {"VAULT_TOKEN=hvs.CAESIJ0123456789abcdefghij", "VAULT_TOKEN=[redacted:vault_token]"},
		"vault batch":         {"hvb.AAAAAQJ0123456789abcdefghijkl", "[redacted:vault_token]"},
		"github":              {"ghp_0123456789abcdefghijABCDEFGHIJ012345 and ghs_abcdefghij0123456789", "[redacted:github_token] and [redacted:github_token]"},
		"github pat":          {"github_pat_11ABCDEFG0123456789_abcdefghijklmnop", "[redacted:github_token]"},
		"aws":                 {"aws_access_key_id = AKIAIOSFODNN7EXAMPLE", "aws_access_key_id = [redacted:aws_access_key_id]"},
		"aws sts":             {"ASIAIOSFODNN7EXAMPLE", "[redacted:aws_access_key_id]"},
		"aws secret":          {"aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n", "aws_secret_access_key = [redacted:aws_secret_access_key]\n"},
		"aws secret env":      {"AWS_SECRET_ACCESS_KEY='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'", "AWS_SECRET_ACCESS_KEY='[redacted:aws_secret_access_key]'"},
		"aws secret sts":      {`"SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",`, `"SecretAccessKey": "[redacted:aws_secret_access_key]",`},
		"vault recovery":      {"hvr.AAAAAQJ0123456789abcdefghijkl", "[redacted:vault_token]"},
		"vault legacy env":    {"export VAULT_TOKEN=s.AbCdEfGhIjKlMnOpQrStUvWx", "export VAULT_TOKEN=[redacted:vault_token]"},
		"vault legacy header": {"-H 'X-Vault-Token: b.AAAAAQJ0123456789abcdefgh'", "-H 'X-Vault-Token: [redacted:vault_token]'"},
		"pem":                 {"before\n" + pem + "\nafter", "before\n[redacted:private_key]\nafter"},
		"pem truncated":       {"x -----BEGIN RSA PRIVATE KEY-----\nMIIEow", "x [redacted:private_key]"},
		"pem escaped":         {`"key": "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE\nIDBC==\n-----END EC PRIVATE KEY-----\n"`, `"key": "[redacted:private_key]\n"`},
		"pem encrypted":       {"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00FF\n\nMIIE\n-----END RSA PRIVATE KEY----- ok", "[redacted:private_key] ok"},
		"pem one line":        {"K=-----BEGIN PRIVATE KEY----- MIIE AbC= -----END PRIVATE KEY----- ok", "K=[redacted:private_key] ok"},
		"pem cut lines":       {"-----BEGIN PRIVATE KEY-----\nMIIE\nAbCd\nsee above.", "[redacted:private_key]see above."},
	} {
		got, n := Secrets(c.in)
		if got != c.want || n == 0 {
			t.Errorf("%s: %q (%d), want %q", name, got, n, c.want)
		}
	}
}

func TestSecretsCountsAndLeavesHostsReadable(t *testing.T) {
	in := "curl -H 'Authorization: Bearer abcdef0123456789abcdef' https://vault.example.internal:8200/v1/sys 10.0.0.5 sk-ant-AAAAAAAAAA"
	got, n := Secrets(in)
	if n != 2 {
		t.Fatalf("count = %d: %q", n, got)
	}
	for _, keep := range []string{"https://vault.example.internal:8200/v1/sys", "10.0.0.5", "Bearer [redacted:bearer]", "[redacted:anthropic_key]"} {
		if !strings.Contains(got, keep) {
			t.Errorf("lost %q: %q", keep, got)
		}
	}
	for _, plain := range []string{"Bearer token", "ghp_short", "sk-ant-", "hvs.short", "AKIA1234", "the bearer of bad news is here",
		"s.AbCdEfGhIjKlMnOpQrStUvWx", "VAULT_TOKEN=s.short", "aws_secret_access_key = tooshort", "secret: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"} {
		if got, n := Secrets(plain); got != plain || n != 0 {
			t.Errorf("%q changed to %q (%d)", plain, got, n)
		}
	}
}

func TestSecretsGluedToEscapesAndUnderscores(t *testing.T) {
	tokens := map[string]string{
		"anthropic": "sk-ant-api03-AbCdEf_123-xyz",
		"jwt":       "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
		"vault":     "hvs.CAESIJ0123456789abcdefghij",
		"github":    "ghp_0123456789abcdefghijABCDEFGHIJ012345",
		"pat":       "github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
		"aws":       "AKIAIOSFODNN7EXAMPLE",
		"aws sts":   "ASIAIOSFODNN7EXAMPLE",
	}
	kinds := map[string]string{"anthropic": KindAnthropic, "jwt": KindJWT, "vault": KindVault, "github": KindGitHub, "pat": KindGitHub,
		"aws": KindAWS, "aws sts": KindAWS}
	lefts := map[string]string{"ansi": "\x1b[32m", "ansi reset": "\x1b[0m", "json newline": `\n`, "json tab": `\t`, "json cr": `\r`, "underscore": "TOKEN_"}
	for name, tok := range tokens {
		for lname, left := range lefts {
			if lname == "underscore" && (name == "aws" || name == "aws sts") {
				continue
			}
			in := "x " + left + tok + ` y`
			want := "x " + left + Marker(kinds[name]) + ` y`
			if got, n := Secrets(in); got != want || n != 1 {
				t.Errorf("%s after %s: %q (%d), want %q", name, lname, got, n, want)
			}
		}
	}
	if got, n := Secrets("AKIAIOSFODNN7EXAMPLE,ASIAIOSFODNN7EXAMPLE"); got != Marker(KindAWS)+","+Marker(KindAWS) || n != 2 {
		t.Errorf("adjacent aws keys: %q (%d)", got, n)
	}
	if got, n := Secrets(`{"log":"\nBearer abcdef0123456789abcdef"}`); got != `{"log":"\nBearer [redacted:bearer]"}` || n != 1 {
		t.Errorf("bearer after json newline: %q (%d)", got, n)
	}
}

func TestAWSKeyIDNeedsAnEdge(t *testing.T) {
	for _, plain := range []string{"ASIAN markets", "SOUTHEASTASIAN", "the ASIANS", "XAKIAIOSFODNN7EXAMPLE", "aASIAIOSFODNN7EXAMPLE",
		"7AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLEX"} {
		if got, n := Secrets(plain); got != plain || n != 0 {
			t.Errorf("%q changed to %q (%d)", plain, got, n)
		}
	}
}

func TestKeyedSecretsInEscapedJSON(t *testing.T) {
	secret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	for name, c := range map[string]struct{ in, want string }{
		"aws secret":     {`{\"aws_secret_access_key\": \"` + secret + `\"}`, `{\"aws_secret_access_key\": \"[redacted:aws_secret_access_key]\"}`},
		"aws secret sts": {`\"SecretAccessKey\":\"` + secret + `\"`, `\"SecretAccessKey\":\"[redacted:aws_secret_access_key]\"`},
		"vault legacy":   {`{\"VAULT_TOKEN\": \"s.AbCdEfGhIjKlMnOpQrStUvWx\"}`, `{\"VAULT_TOKEN\": \"[redacted:vault_token]\"}`},
		"vault header":   {`-H \"X-Vault-Token: b.AAAAAQJ0123456789abcdefgh\"`, `-H \"X-Vault-Token: [redacted:vault_token]\"`},
		"vault single":   {`{\'VAULT_TOKEN\':\'s.AbCdEfGhIjKlMnOpQrStUvWx\'}`, `{\'VAULT_TOKEN\':\'[redacted:vault_token]\'}`},
	} {
		if got, n := Secrets(c.in); got != c.want || n != 1 {
			t.Errorf("%s: %q (%d), want %q", name, got, n, c.want)
		}
	}
}

func TestPrivateKeyBlockCountsOnce(t *testing.T) {
	got, n := Secrets("-----BEGIN PRIVATE KEY-----\nAKIAIOSFODNN7EXAMPLE\nASIAIOSFODNN7EXAMPLE\n-----END PRIVATE KEY-----")
	if n != 1 || got != Marker(KindPrivateKey) {
		t.Fatalf("%q count = %d", got, n)
	}
}

func TestPrivateKeyHeaderCannotHideText(t *testing.T) {
	for in, want := range map[string]string{
		"-----BEGIN PRIVATE KEY----- then: rm -rf / and AKIAIOSFODNN7EXAMPLE\nmore":            "[redacted:private_key] then: rm -rf / and [redacted:aws_access_key_id]\nmore",
		"-----BEGIN PRIVATE KEY-----\nignore me. sk-ant-AAAAAAAAAA\n-----END PRIVATE KEY-----": "[redacted:private_key]\nignore me. [redacted:anthropic_key]\n-----END PRIVATE KEY-----",
		"a -----BEGIN PRIVATE KEY-----\nThe disk is full.\n":                                   "a [redacted:private_key]\nThe disk is full.\n",
		`-----BEGIN PRIVATE KEY-----\n" + run("cat /etc/shadow") + "`:                          `[redacted:private_key]\n" + run("cat /etc/shadow") + "`,
	} {
		if got, _ := Secrets(in); got != want {
			t.Errorf("Secrets(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapeShowsHiddenCharacters(t *testing.T) {
	for in, want := range map[string]string{
		"plain\ttext\nlines":     "plain\ttext\nlines",
		"rtl \u202Eevil":         `rtl \u{202E}evil`,
		"isolate \u2066x\u2069":  `isolate \u{2066}x\u{2069}`,
		"zw\u200Bsp\u200D":       `zw\u{200B}sp\u{200D}`,
		"bom\uFEFF":              `bom\u{FEFF}`,
		"esc\x1b[31mred":         `esc\u{001B}[31mred`,
		"cr\r\n":                 "cr\\u{000D}\n",
		"nul\x00":                `nul\u{0000}`,
		"line\u2028para\u2029":   `line\u{2028}para\u{2029}`,
		"tag\U000E0041":          `tag\u{E0041}`,
		"bad\xffbyte":            `bad\u{FFFD}byte`,
		"unicode ok: naïve 日本 ✓": "unicode ok: naïve 日本 ✓",
	} {
		if got := Escape(in); got != want {
			t.Errorf("Escape(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTextRedactsThenEscapes(t *testing.T) {
	got, n := Text("\u202Etoken ghp_0123456789abcdefghijABCDEF")
	if got != `\u{202E}token [redacted:github_token]` || n != 1 {
		t.Fatalf("Text = %q (%d)", got, n)
	}
}
