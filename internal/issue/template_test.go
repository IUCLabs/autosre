package issue

import (
	"math/rand/v2"
	"strings"
	"testing"
)

const testRef = "inc-0123456789abcdef"

// hostile values a label or annotation could carry; none may reach a public issue.
var hostile = []string{
	"prodnxsr0011.main.unkin.net",
	"10.10.12.34",
	"fd00::1234",
	"https://grafana.k8s.syd1.au.unkin.net/d/abc",
	"litellm-postgres-4",
	"@benvin please look",
	"#123",
	"--> <script>alert(1)</script> <!--",
	"[click](http://evil.example)",
	"`rm -rf /`",
	"ghs_0123456789abcdefghijklmnopqrstuvwxyz",
	"db.internal:5432",
	"/var/lib/postgresql/data",
	"tenant-acme",
	"ünïcödé-host",
}

func TestRenderLeaksNoLabelValues(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for i := range 2000 {
		labels := map[string]string{}
		ann := map[string]string{}
		var planted []string
		for j := range 1 + rng.IntN(6) {
			v := hostile[rng.IntN(len(hostile))]
			if rng.IntN(2) == 0 {
				v += "-" + strings.Repeat("x", rng.IntN(4)) + "zq"
			}
			planted = append(planted, v)
			labels[[]string{"instance", "pod", "namespace", "job", "host", "url", "cluster"}[j]] = v
		}
		// The alert name is rule-authored and rendered when it is an identifier; anything else in it must be dropped.
		if v := hostile[rng.IntN(len(hostile))]; rng.IntN(3) == 0 && !alertNameRE.MatchString(v) {
			labels["alertname"], labels["severity"] = v, v
			planted = append(planted, v)
		} else {
			labels["alertname"], labels["severity"] = "CNPGUnhealthy", "warning"
		}
		ann["description"] = "Host " + planted[0] + " is down"
		ann["runbook_url"] = "https://wiki.example/runbook"
		switch rng.IntN(4) {
		case 0:
			ann["sre_public_summary"] = "Database " + planted[0] + " lost quorum"
		case 1:
			ann["sre_public_summary"] = "The database cluster lost quorum."
		case 2:
			ann["sre_public_summary"] = "See " + hostile[rng.IntN(len(hostile))]
		}
		r, err := Render(testRef, labels, ann, "sre_public_summary")
		if err != nil {
			t.Fatal(err)
		}
		out := r.Title + "\n" + r.Body
		for _, v := range append(planted, ann["description"], ann["runbook_url"]) {
			if strings.Contains(out, v) {
				t.Fatalf("case %d: %q leaked into\n%s", i, v, out)
			}
		}
		for _, bad := range []string{"http", "://", "@", "<script", "](", "unkin", "10.10.", "prodnxsr"} {
			if strings.Contains(strings.ToLower(out), bad) {
				t.Fatalf("case %d: %q in\n%s", i, bad, out)
			}
		}
		if strings.Count(out, "<!--") != 1 || strings.Count(out, "-->") != 1 || !strings.HasPrefix(r.Body, Marker(testRef)+"\n") {
			t.Fatalf("case %d: marker not intact:\n%s", i, r.Body)
		}
	}
}

func TestRenderTemplate(t *testing.T) {
	r, err := Render(testRef, map[string]string{"alertname": "KubePodCrashLooping", "severity": "Critical"},
		map[string]string{"sre_public_summary": "A pod is restarting repeatedly."}, "sre_public_summary")
	if err != nil {
		t.Fatal(err)
	}
	if r.Title != "Alert: KubePodCrashLooping" || r.SummaryDropped {
		t.Fatalf("title=%q dropped=%v", r.Title, r.SummaryDropped)
	}
	for _, want := range []string{"<!-- sre-incident:" + testRef + " -->", "`KubePodCrashLooping`", "**Severity:** critical", "`" + testRef + "`", "A pod is restarting repeatedly."} {
		if !strings.Contains(r.Body, want) {
			t.Errorf("body lacks %q:\n%s", want, r.Body)
		}
	}
	r, _ = Render(testRef, map[string]string{"alertname": "bad name!", "severity": "sev1"}, map[string]string{"sre_public_summary": "Disk on db01 full"}, "sre_public_summary")
	if r.Title != "Alert fired" || !strings.Contains(r.Body, "unspecified") || !r.SummaryDropped || strings.Contains(r.Body, "db01") {
		t.Fatalf("hostile name/severity/summary kept: %+v", r)
	}
	if _, err := Render("fp-3f6c2a1b", nil, nil, ""); err == nil {
		t.Fatal("a non-opaque reference must be refused")
	}
}

func TestSanitiseSummary(t *testing.T) {
	labels := map[string]string{"alertname": "Quorum", "namespace": "payments", "pod": "ab"}
	for in, keep := range map[string]bool{
		"The database cluster lost quorum.":       true,
		"Replication lag over 90% (5 minutes).":   true,
		"Quorum lost; writes are failing":         true,
		"Short: ab":                               true,
		"Pods in payments are failing":            false,
		"Host is down.Check it":                   false,
		"Node 10.0.0.1 is down":                   false,
		"Node web01 is down":                      false,
		"See https:  example":                     true,
		"Ping @oncall":                            false,
		"Issue #12 again":                         false,
		"Use `kubectl`":                           false,
		"<b>bold</b>":                             false,
		"Disk / is full":                          false,
		strings.Repeat("word ", maxSummary/5+1):   false,
		"Multi\nline\ttext   collapses":           true,
		"Ünïcode prose":                           false,
		"An_underscore_name":                      false,
		"Cluster prodnxsr0011 cannot reach peers": false,
	} {
		got := SanitiseSummary(in, labels)
		if (got != "") != keep {
			t.Errorf("SanitiseSummary(%q) = %q, keep=%v", in, got, keep)
		}
	}
	if got := SanitiseSummary("Multi\nline\ttext   collapses", nil); got != "Multi line text collapses" {
		t.Fatalf("whitespace not collapsed: %q", got)
	}
}

func TestRouter(t *testing.T) {
	r, err := NewRouter("sre_issue_repo", "IUCLabs/argocd-apps", []string{"IUCLabs/vmalerts", "IUCLabs/puppet-prod"})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ann, want, reason string
	}{
		{"", "IUCLabs/argocd-apps", FallbackMissing},
		{"IUCLabs/vmalerts", "IUCLabs/vmalerts", ""},
		{"  iuclabs/PUPPET-PROD ", "IUCLabs/puppet-prod", ""},
		{"IUCLabs/argocd-apps", "IUCLabs/argocd-apps", ""},
		{"IUCLabs/golib", "IUCLabs/argocd-apps", FallbackNotAllowed},
		{"evil/vmalerts", "IUCLabs/argocd-apps", FallbackNotAllowed},
		{"IUCLabs/vmalerts/../../x", "IUCLabs/argocd-apps", FallbackInvalid},
		{"https://github.com/IUCLabs/vmalerts", "IUCLabs/argocd-apps", FallbackInvalid},
		{"IUCLabs/vmalerts.git", "IUCLabs/argocd-apps", FallbackInvalid},
		{"vmalerts", "IUCLabs/argocd-apps", FallbackInvalid},
	}
	for _, c := range cases {
		got, reason := r.Route(map[string]string{"sre_issue_repo": c.ann})
		if got != c.want || reason != c.reason {
			t.Errorf("Route(%q) = %q, %q; want %q, %q", c.ann, got, reason, c.want, c.reason)
		}
	}
	for _, bad := range [][]string{{"argocd-apps"}, {"IUCLabs/argocd-apps", "../x"}} {
		if _, err := NewRouter("a", bad[0], bad[1:]); err == nil {
			t.Errorf("NewRouter(%v) accepted an invalid repo", bad)
		}
	}
}
