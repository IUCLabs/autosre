package incident

import (
	"fmt"
	"slices"
	"testing"
)

func defaultGroupConfig() GroupConfig {
	return GroupConfig{IgnoreLabels: DefaultGroupIgnoreLabels}
}

func pkgAlert(host string) map[string]string {
	return map[string]string{
		"alertgroup":   "packages",
		"alertname":    "HostPackageUpdatesFailing",
		"host":         host,
		"severity":     "warning",
		"stats_result": "failed",
	}
}

func mustKey(t *testing.T, labels, ann map[string]string, cfg GroupConfig) GroupKey {
	t.Helper()
	g, ok := DeriveGroupKey(labels, ann, cfg)
	if !ok || g.Key == "" {
		t.Fatalf("not grouped: %+v", g)
	}
	return g
}

func TestGroupKeyHostPackageUpdatesFailing(t *testing.T) {
	keys := map[string]bool{}
	for i := range 35 {
		g := mustKey(t, pkgAlert(fmt.Sprintf("host%02d.example.com", i)), nil, defaultGroupConfig())
		if g.Source != GroupSourceDefault {
			t.Fatalf("source = %q", g.Source)
		}
		if want := []string{"alertgroup", "severity", "stats_result"}; !slices.Equal(g.By, want) {
			t.Fatalf("by = %v, want %v", g.By, want)
		}
		keys[g.Key] = true
	}
	if len(keys) != 1 {
		t.Fatalf("35 hosts gave %d keys, want 1", len(keys))
	}
	other := pkgAlert("host00.example.com")
	other["severity"] = "critical"
	if g := mustKey(t, other, nil, defaultGroupConfig()); keys[g.Key] {
		t.Fatal("a different severity shares the key")
	}
}

func TestGroupKeyAlertnamesNeverShare(t *testing.T) {
	a := mustKey(t, map[string]string{"alertname": "A", "job": "x"}, nil, defaultGroupConfig())
	b := mustKey(t, map[string]string{"alertname": "B", "job": "x"}, nil, defaultGroupConfig())
	if a.Key == b.Key {
		t.Fatal("different alertnames share a key")
	}
	cfg := GroupConfig{Rules: map[string]GroupRule{"A": {By: []string{"job"}}, "B": {By: []string{"job"}}}}
	if mustKey(t, map[string]string{"alertname": "A", "job": "x"}, nil, cfg).Key == mustKey(t, map[string]string{"alertname": "B", "job": "x"}, nil, cfg).Key {
		t.Fatal("different alertnames share a key under the same by rule")
	}
}

func TestGroupKeyConfigIgnore(t *testing.T) {
	zone := func(z, host string) map[string]string {
		return map[string]string{"alertname": "DnsUpdaterZoneUpdateFailing", "zone": z, "host": host, "severity": "warning"}
	}
	def := defaultGroupConfig()
	if mustKey(t, zone("a.example.com", "ns1.example.com"), nil, def).Key == mustKey(t, zone("b.example.com", "ns1.example.com"), nil, def).Key {
		t.Fatal("zones grouped without a rule")
	}
	cfg := defaultGroupConfig()
	cfg.Rules = map[string]GroupRule{"DnsUpdaterZoneUpdateFailing": {Ignore: []string{"zone"}}}
	a := mustKey(t, zone("a.example.com", "ns1.example.com"), nil, cfg)
	b := mustKey(t, zone("b.example.com", "ns2.example.com"), nil, cfg)
	if a.Key != b.Key || a.Source != GroupSourceConfig || !slices.Equal(a.By, []string{"severity"}) {
		t.Fatalf("ignore rule: %+v %+v", a, b)
	}
}

func TestGroupKeyRules(t *testing.T) {
	labels := map[string]string{"alertname": "X", "job": "j", "host": "h.example.com", "env": "prod"}
	cases := map[string]struct {
		cfg     GroupConfig
		ann     map[string]string
		ok      bool
		source  string
		by      []string
		annFail bool
	}{
		"default":                 {cfg: defaultGroupConfig(), ok: true, source: GroupSourceDefault, by: []string{"env", "job"}},
		"no ignore list":          {cfg: GroupConfig{}, ok: true, source: GroupSourceDefault, by: []string{"env", "host", "job"}},
		"config by":               {cfg: GroupConfig{Rules: map[string]GroupRule{"X": {By: []string{"job", "alertname", "job"}}}}, ok: true, source: GroupSourceConfig, by: []string{"job"}},
		"config disabled":         {cfg: GroupConfig{Rules: map[string]GroupRule{"X": {Disabled: true}}}, source: GroupSourceConfig},
		"config beats annotation": {cfg: GroupConfig{Rules: map[string]GroupRule{"X": {By: []string{"env"}}}}, ann: map[string]string{GroupByAnnotation: "job"}, ok: true, source: GroupSourceConfig, by: []string{"env"}},
		"rule for other alert":    {cfg: GroupConfig{Rules: map[string]GroupRule{"Y": {Disabled: true}}}, ok: true, source: GroupSourceDefault, by: []string{"env", "host", "job"}},
		"annotation":              {cfg: defaultGroupConfig(), ann: map[string]string{GroupByAnnotation: " job ,  env,"}, ok: true, source: GroupSourceAnnotation, by: []string{"env", "job"}},
		"annotation none":         {cfg: defaultGroupConfig(), ann: map[string]string{GroupByAnnotation: " none "}, source: GroupSourceAnnotation},
		"annotation invalid":      {cfg: defaultGroupConfig(), ann: map[string]string{GroupByAnnotation: "job, bad-name"}, ok: true, source: GroupSourceDefault, by: []string{"env", "job"}, annFail: true},
		"annotation empty":        {cfg: defaultGroupConfig(), ann: map[string]string{GroupByAnnotation: " , "}, ok: true, source: GroupSourceDefault, by: []string{"env", "job"}, annFail: true},
		"annotation none mixed":   {cfg: defaultGroupConfig(), ann: map[string]string{GroupByAnnotation: "none,job"}, ok: true, source: GroupSourceAnnotation, by: []string{"job", "none"}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			g, ok := DeriveGroupKey(labels, c.ann, c.cfg)
			if ok != c.ok || g.Source != c.source || !slices.Equal(g.By, c.by) || (g.AnnotationErr != nil) != c.annFail {
				t.Fatalf("got ok=%v %+v", ok, g)
			}
			if ok == (g.Key == "") {
				t.Fatalf("ok=%v but key %q", ok, g.Key)
			}
		})
	}
}

func TestGroupKeyMissingAlertname(t *testing.T) {
	for _, labels := range []map[string]string{nil, {"host": "h.example.com"}, {"alertname": ""}} {
		if g, ok := DeriveGroupKey(labels, nil, defaultGroupConfig()); ok || g.Key != "" {
			t.Fatalf("%v grouped: %+v", labels, g)
		}
	}
}

func TestGroupKeyStable(t *testing.T) {
	a := map[string]string{"alertname": "X", "a": "1", "b": "2", "c": "3"}
	want := mustKey(t, a, nil, GroupConfig{}).Key
	for range 50 {
		b := map[string]string{"c": "3", "alertname": "X", "b": "2", "a": "1"}
		if got := mustKey(t, b, nil, GroupConfig{}).Key; got != want {
			t.Fatalf("key depends on label order: %s != %s", got, want)
		}
	}
	if len(want) != 64 {
		t.Fatalf("key %q is not hex sha256", want)
	}
}

func TestGroupKeyEncodingUnambiguous(t *testing.T) {
	pairs := [][2]map[string]string{
		{{"alertname": "X", "a": "b,c=d"}, {"alertname": "X", "a": "b", "c": "d"}},
		{{"alertname": "X", "a": "b=c"}, {"alertname": "X", "a=b": "c"}},
		{{"alertname": "X", "ab": "c"}, {"alertname": "X", "a": "bc"}},
		{{"alertname": "X", "a": "b\x00c\x00d"}, {"alertname": "X", "a": "b", "c": "d"}},
		{{"alertname": "Xa", "b": "c"}, {"alertname": "X", "ab": "c"}},
		{{"alertname": "X", "a": "1"}, {"alertname": "X", "b": "1"}},
	}
	for _, p := range pairs {
		if mustKey(t, p[0], nil, GroupConfig{}).Key == mustKey(t, p[1], nil, GroupConfig{}).Key {
			t.Fatalf("%v and %v share a key", p[0], p[1])
		}
	}
}

func TestGroupKeyByMissingLabelIsEmpty(t *testing.T) {
	cfg := GroupConfig{Rules: map[string]GroupRule{"X": {By: []string{"zone"}}}}
	a := mustKey(t, map[string]string{"alertname": "X"}, nil, cfg)
	b := mustKey(t, map[string]string{"alertname": "X", "zone": ""}, nil, cfg)
	c := mustKey(t, map[string]string{"alertname": "X", "zone": "z"}, nil, cfg)
	if a.Key != b.Key || a.Key == c.Key {
		t.Fatalf("missing vs empty vs set: %s %s %s", a.Key, b.Key, c.Key)
	}
	d := mustKey(t, map[string]string{"alertname": "X", "job": "j"}, nil, GroupConfig{})
	e := mustKey(t, map[string]string{"alertname": "X", "job": "j", "zone": ""}, nil, GroupConfig{})
	if d.Key != e.Key || !slices.Equal(e.By, []string{"job"}) {
		t.Fatalf("empty label changed the default key: %+v %+v", d, e)
	}
}

func TestGroupRuleValidate(t *testing.T) {
	cases := map[string]struct {
		rule GroupRule
		ok   bool
	}{
		"by":               {rule: GroupRule{By: []string{"job"}}, ok: true},
		"ignore":           {rule: GroupRule{Ignore: []string{"zone"}}, ok: true},
		"disabled":         {rule: GroupRule{Disabled: true}, ok: true},
		"empty":            {rule: GroupRule{}},
		"by and ignore":    {rule: GroupRule{By: []string{"a"}, Ignore: []string{"b"}}},
		"by and disabled":  {rule: GroupRule{By: []string{"a"}, Disabled: true}},
		"bad by":           {rule: GroupRule{By: []string{"a-b"}}},
		"bad ignore":       {rule: GroupRule{Ignore: []string{"1a"}}},
		"ignore alertname": {rule: GroupRule{Ignore: []string{"alertname"}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if err := c.rule.Validate(); (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
		})
	}
}
