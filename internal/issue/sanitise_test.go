package issue

import "testing"

func TestScrubFailsClosed(t *testing.T) {
	for in, want := range map[string]string{
		"The database cluster lost quorum.":                "",
		"Replication lag over 90% for 5 minutes":           "",
		"Upgrade to v1.2.3, e.g. via the chart":            "",
		"It returns 1.5 times the expected rows":           "",
		"Retries at 10:30:00 every day":                    "",
		"Writes fail; i.e. the primary is read-only":       "",
		"Use std::vec in the parser":                       "",
		"Use std::vector in the parser":                    "",
		"call cafe::bar first":                             "",
		"the xdead::beefy symbol":                          "",
		"peer dead::beef unreachable":                      RuleIP,
		"peer fd::a unreachable":                           RuleIP,
		"path a::b resolved":                               RuleIP,
		"peer _dead::beef_ unreachable":                    RuleIP,
		"peer dead::beef_ unreachable":                     RuleIP,
		"peer ::dead:beef unreachable":                     RuleIP,
		"peer dead:beef:: unreachable":                     RuleIP,
		"peer fd:: unreachable":                            RuleIP,
		"std::vector":                                      "",
		"cafe::bar":                                        "",
		"serde::de::Deserialize":                           "",
		"::":                                               "",
		"see https://grafana.example/d/abc":                RuleURL,
		"open hxxp colon slash slash":                      RuleURL,
		"visit www.example.com":                            RuleURL,
		"git+ssh://host/repo":                              RuleURL,
		"mail ops@unkin.net":                               RuleEmail,
		"mail ops＠unkin.net":                               RuleEmail,
		"ping @benvin please":                              RuleMention,
		"(@oncall) look":                                   RuleMention,
		"node 10.10.12.34 is down":                         RuleIP,
		"node 10.10.12.34:9100 is down":                    RuleIP,
		"peer fd00::1234 unreachable":                      RuleIP,
		"peer [2001:db8::1]:443 unreachable":               RuleIP,
		"host:2001:db8::1":                                 RuleIP,
		"address 2001:db8::1: connection refused":          RuleIP,
		"peer=2001:db8::1:":                                RuleIP,
		"dial ::1: refused":                                RuleIP,
		"from fe80::1%eth0: timeout":                       RuleIP,
		"from fe80::1%eth0. timeout":                       RuleIP,
		"bad:dead:beef:2001:db8:0:0:0:1 here":              RuleIP,
		"tail 2001:db8::1.":                                RuleIP,
		"mapped ::ffff:a00:1 only":                         RuleIP,
		"at 10:30:45: retry":                               "",
		"ratio 1:2:3 holds":                                "",
		"see #45":                                          RuleIssueRef,
		"#45 again":                                        RuleIssueRef,
		"fixed in owner/repo#12":                           RuleIssueRef,
		"tracked as GH-7":                                  RuleIssueRef,
		"pr gh-123":                                        RuleIssueRef,
		"host prodnxsr0011.main.unkin.net is down":         RuleHostname,
		"host prodnxsr0011[.]main[.]unkin[.]net":           RuleHostname,
		"host db。internal is down":                         RuleHostname,
		"host exa\u200bmple.co\u200bm":                     RuleHostname,
		"db.internal:5432 refused":                         RuleHostname,
		"svc vmselect.observability.svc fails":             RuleHostname,
		"edit main.go":                                     RuleHostname,
		"token ghp_0123456789abcdefghijABCDEFGHIJ":         RuleToken,
		"token gho_0123456789abcdefghij0123":               RuleToken,
		"token ghs_0123456789abcdefghijklmnopqrstuvwx":     RuleToken,
		"jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig":     RuleToken,
		"sha d41d8cd98f00b204e9800998ecf8427e":             RuleToken,
		"key dGhpcyBpcyBhIHZlcnkgbG9uZyBiYXNlNjQgc3RyaW5n": RuleToken,
		"aws AKIAABCDEFGHIJKLMNOP":                         RuleToken,
		"-----BEGIN RSA PRIVATE KEY----- MII":              RuleToken,
		"click <a>here</a>":                                RuleHTML,
		"hidden <!-- comment -->":                          RuleHTML,
	} {
		if got := Scrub(in); got != want {
			t.Errorf("Scrub(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestForgesMarker(t *testing.T) {
	for in, want := range map[string]bool{
		"plain text":                        false,
		"a -> b":                            false,
		"<!-- x":                            true,
		"x -->":                             true,
		"sre-incident:iss-0123456789abcdef": true,
		"SRE-INCIDENT:inc-0":                true,
	} {
		if got := ForgesMarker(in); got != want {
			t.Errorf("ForgesMarker(%q) = %v", in, got)
		}
	}
}
