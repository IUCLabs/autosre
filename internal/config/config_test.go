package config

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/IUCLabs/autosre/internal/auth"
	"github.com/IUCLabs/autosre/internal/incident"
	"github.com/IUCLabs/autosre/internal/issue/provider"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadDefaultsWithoutFile(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatalf("got %+v, want defaults %+v", cfg, Default())
	}
}

func TestLoadFileOverridesDefaults(t *testing.T) {
	p := writeFile(t, "listen_addr: 127.0.0.1:9000\nlog_level: debug\nshutdown_delay: 2s\nshutdown_timeout: 5s\n")
	cfg, err := Load(p, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != "127.0.0.1:9000" || cfg.LogLevel != "debug" || cfg.ShutdownDelay != 2*time.Second || cfg.ShutdownTimeout != 5*time.Second {
		t.Fatalf("file values not applied: %+v", cfg)
	}
	if cfg.LogFormat != "json" {
		t.Fatalf("unset field lost its default: %q", cfg.LogFormat)
	}
}

func TestLoadEmptyFileKeepsDefaults(t *testing.T) {
	cfg, err := Load(writeFile(t, ""), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg, Default()) {
		t.Fatalf("got %+v", cfg)
	}
}

func TestEnvOverridesFile(t *testing.T) {
	p := writeFile(t, "listen_addr: :9000\nlog_format: json\n")
	cfg, err := Load(p, env(map[string]string{
		"AUTOSRE_LISTEN_ADDR":      ":9100",
		"AUTOSRE_LOG_FORMAT":       "text",
		"AUTOSRE_LOG_LEVEL":        "WARN",
		"AUTOSRE_SHUTDOWN_DELAY":   "0s",
		"AUTOSRE_SHUTDOWN_TIMEOUT": "2s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.ListenAddr, want.LogFormat, want.LogLevel, want.ShutdownDelay, want.ShutdownTimeout = ":9100", "text", "WARN", 0, 2*time.Second
	if !reflect.DeepEqual(cfg, want) {
		t.Fatalf("got %+v, want %+v", cfg, want)
	}
}

func TestEmptyEnvDoesNotOverride(t *testing.T) {
	cfg, err := Load(writeFile(t, "listen_addr: :9000\n"), env(map[string]string{"AUTOSRE_LISTEN_ADDR": ""}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListenAddr != ":9000" {
		t.Fatalf("empty env var overrode file: %q", cfg.ListenAddr)
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]struct {
		file string
		env  map[string]string
		want string
	}{
		"unknown key":                    {file: "listen_adr: :1\n", want: "listen_adr"},
		"bad yaml":                       {file: "listen_addr: [\n", want: "parse config"},
		"bad level":                      {file: "log_level: loud\n", want: "log_level"},
		"bad format":                     {file: "log_format: xml\n", want: "log_format"},
		"zero timeout":                   {file: "shutdown_timeout: 0s\n", want: "shutdown_timeout"},
		"bare int timeout":               {file: "shutdown_timeout: 30\n", want: "parse config"},
		"ns timeout":                     {file: "shutdown_timeout: 30ns\n", want: "shutdown_timeout"},
		"sub-second env":                 {env: map[string]string{"AUTOSRE_SHUTDOWN_TIMEOUT": "500ms"}, want: "shutdown_timeout"},
		"bare int delay":                 {file: "shutdown_delay: 5\n", want: "parse config"},
		"sub-second delay":               {file: "shutdown_delay: 500ms\n", want: "shutdown_delay"},
		"negative delay":                 {file: "shutdown_delay: -1s\n", want: "shutdown_delay"},
		"bad env duration":               {env: map[string]string{"AUTOSRE_SHUTDOWN_TIMEOUT": "soon"}, want: "AUTOSRE_SHUTDOWN_TIMEOUT"},
		"bad env delay":                  {env: map[string]string{"AUTOSRE_SHUTDOWN_DELAY": "soon"}, want: "AUTOSRE_SHUTDOWN_DELAY"},
		"empty listen addr":              {file: "listen_addr: \"\"\n", want: "listen_addr"},
		"short token":                    {env: map[string]string{"AUTOSRE_WEBHOOK_TOKEN": "short"}, want: "AUTOSRE_WEBHOOK_TOKEN"},
		"token in yaml":                  {file: "webhook_token: abcdefghijklmnopqrstuvwxyz\n", want: "webhook_token"},
		"tiny body limit":                {file: "webhook_max_body_bytes: 10\n", want: "webhook_max_body_bytes"},
		"bad body env":                   {env: map[string]string{"AUTOSRE_WEBHOOK_MAX_BODY_BYTES": "4MiB"}, want: "AUTOSRE_WEBHOOK_MAX_BODY_BYTES"},
		"url no scheme":                  {file: "alertmanager_urls: [am:9093]\n", want: "alertmanager_urls[0]"},
		"url with creds":                 {env: map[string]string{"AUTOSRE_ALERTMANAGER_URLS": "http://a:9093,http://u:p@b:9093"}, want: "alertmanager_urls[1]"},
		"url with query":                 {file: "alertmanager_urls: [\"http://am:9093/?x=1\"]\n", want: "alertmanager_urls[0]"},
		"sub-second poll":                {file: "poll_interval: 500ms\n", want: "poll_interval"},
		"timeout > poll":                 {file: "poll_interval: 5s\npoll_timeout: 10s\n", want: "poll_timeout"},
		"bad poll env":                   {env: map[string]string{"AUTOSRE_POLL_TIMEOUT": "soon"}, want: "AUTOSRE_POLL_TIMEOUT"},
		"bad receiver":                   {file: "poll_receiver: \"(\"\n", want: "poll_receiver"},
		"sub-second interval":            {file: "incident_interval: 100ms\n", want: "incident_interval"},
		"bare int interval":              {file: "incident_interval: 10\n", want: "parse config"},
		"padded short token":             {env: map[string]string{"AUTOSRE_WEBHOOK_TOKEN": "  short-token  \n"}, want: "AUTOSRE_WEBHOOK_TOKEN"},
		"app without install":            {file: "github_app_id: \"123\"\ngithub_private_key_file: /k\n", want: "github_installation_id"},
		"app without key":                {file: "github_app_id: \"123\"\ngithub_installation_id: 9\n", want: "github_private_key_file"},
		"app with two keys":              {file: "github_app_id: \"123\"\ngithub_installation_id: 9\ngithub_private_key_file: /k\n", env: map[string]string{"AUTOSRE_GITHUB_PRIVATE_KEY": "pem"}, want: "exactly one"},
		"key without app":                {env: map[string]string{"AUTOSRE_GITHUB_PRIVATE_KEY": "pem"}, want: "github_app_id"},
		"install without app":            {file: "github_installation_id: 9\n", want: "github_app_id"},
		"bad app id":                     {env: map[string]string{"AUTOSRE_GITHUB_APP_ID": "12 3", "AUTOSRE_GITHUB_INSTALLATION_ID": "9", "AUTOSRE_GITHUB_PRIVATE_KEY": "pem"}, want: "github_app_id"},
		"bad install env":                {env: map[string]string{"AUTOSRE_GITHUB_INSTALLATION_ID": "nine"}, want: "AUTOSRE_GITHUB_INSTALLATION_ID"},
		"api url creds":                  {file: "github_api_url: https://u:p@api.github.com\n", want: "github_api_url"},
		"api url scheme":                 {file: "github_api_url: api.github.com\n", want: "github_api_url"},
		"github timeout low":             {file: "github_timeout: 500ms\n", want: "github_timeout"},
		"github timeout high":            {env: map[string]string{"AUTOSRE_GITHUB_TIMEOUT": "5m"}, want: "github_timeout"},
		"removed default repo":           {file: "issue_default_repo: IUCLabs/argocd-apps\n", want: "issue_default_repo"},
		"bad allowed env":                {env: map[string]string{"AUTOSRE_ISSUE_ALLOWED_REPOS": "IUCLabs/vmalerts,../etc"}, want: "AUTOSRE_ISSUE_ALLOWED_REPOS"},
		"bad github repo":                {file: "issue_allowed_repos:\n  github: [argocd-apps]\n", want: "issue_allowed_repos.github"},
		"bad provider name":              {file: "issue_allowed_repos:\n  GitHub: [o/r]\n", want: "issue_allowed_repos"},
		"bad private path":               {file: "issue_private_repos:\n  wiki: [/abs]\n", want: "issue_private_repos"},
		"bad api label":                  {file: "issue_api_labels: [\"a,b\"]\n", want: "issue_api_labels[0]"},
		"short api token":                {env: map[string]string{"AUTOSRE_API_TOKEN": " short \n"}, want: "AUTOSRE_API_TOKEN"},
		"label too long":                 {file: "issue_label: " + strings.Repeat("a", 51) + "\n", want: "issue_label"},
		"empty label":                    {file: "issue_label: \"\"\n", want: "issue_label"},
		"removed annotation":             {file: "issue_repo_annotation: x\n", want: "issue_repo_annotation"},
		"sub-second issues":              {file: "issue_interval: 100ms\n", want: "issue_interval"},
		"zero max attempts":              {file: "issue_max_attempts: 0\n", want: "issue_max_attempts"},
		"huge max attempts":              {env: map[string]string{"AUTOSRE_ISSUE_MAX_ATTEMPTS": "1001"}, want: "issue_max_attempts"},
		"bad max attempts env":           {env: map[string]string{"AUTOSRE_ISSUE_MAX_ATTEMPTS": "ten"}, want: "AUTOSRE_ISSUE_MAX_ATTEMPTS"},
		"removed opened_resolved":        {file: "issue_opened_resolved: true\n", want: "issue_opened_resolved"},
		"bad leader mode":                {file: "leader_election: on\n", want: "leader_election"},
		"bad leader mode env":            {env: map[string]string{"AUTOSRE_LEADER_ELECTION": "yes"}, want: "leader_election"},
		"bad lease name":                 {file: "leader_election_lease: Auto_SRE\n", want: "leader_election_lease"},
		"empty lease name":               {file: "leader_election_lease: \"\"\n", want: "leader_election_lease"},
		"bad lease namespace":            {file: "leader_election_namespace: a.b\n", want: "leader_election_namespace"},
		"bad pod name":                   {env: map[string]string{"AUTOSRE_POD_NAME": "Pod A"}, want: "AUTOSRE_POD_NAME"},
		"pod name in yaml":               {file: "pod_name: a\n", want: "pod_name"},
		"empty llm command":              {file: "llm_command: []\n", want: "llm_command"},
		"llm text output":                {file: "llm_command: [claude, -p]\n", want: "--output-format json"},
		"llm stream output":              {file: "llm_command: [claude, -p, --output-format, stream-json]\n", want: "--output-format must be json"},
		"llm no print":                   {file: "llm_command: [claude, --output-format, json]\n", want: "-p or --print"},
		"llm runner flag":                {file: "llm_command: [claude, -p, --output-format, json, --max-turns, \"50\"]\n", want: "--max-turns"},
		"llm unlisted flag":              {file: "llm_command: [claude, -p, --output-format, json, --agents, \"{}\"]\n", want: "not an allowed claude flag"},
		"llm trailing value flag no arg": {file: "llm_command: [claude, -p, --output-format, json, --append-system-prompt]\n", want: "needs a value"},
		"llm no claude":                  {file: "llm_command: [ccproxy, key, exec, --]\n", want: "no claude argument"},
		"llm empty argv0":                {file: "llm_command: [\"\", -p, --output-format, json]\n", want: "argument 0 is empty"},
		"llm huge arg":                   {file: "llm_command: [claude, -p, --output-format, json, --append-system-prompt, " + strings.Repeat("a", 4097) + "]\n", want: "llm_command[5]"},
		"llm env not json":               {env: map[string]string{"AUTOSRE_LLM_COMMAND": "claude -p"}, want: "AUTOSRE_LLM_COMMAND"},
		"llm bad model":                  {file: "llm_model: \"sonnet; rm\"\n", want: "llm_model"},
		"llm tools flag":                 {file: "llm_tools: --dangerously-skip-permissions\n", want: "llm_tools"},
		"llm tools newline":              {env: map[string]string{"AUTOSRE_LLM_TOOLS": "Bash\nRead"}, want: "llm_tools"},
		"llm tools long":                 {file: "llm_tools: " + strings.Repeat("a", 513) + "\n", want: "llm_tools"},
		"llm timeout low":                {file: "llm_timeout: 5s\n", want: "llm_timeout"},
		"llm timeout high":               {env: map[string]string{"AUTOSRE_LLM_TIMEOUT": "2h"}, want: "llm_timeout"},
		"llm negative turns":             {file: "llm_max_turns: -1\n", want: "llm_max_turns"},
		"llm many turns":                 {env: map[string]string{"AUTOSRE_LLM_MAX_TURNS": "101"}, want: "llm_max_turns"},
		"llm bad turns env":              {env: map[string]string{"AUTOSRE_LLM_MAX_TURNS": "ten"}, want: "AUTOSRE_LLM_MAX_TURNS"},
		"llm negative budget":            {file: "llm_max_budget_usd: -0.5\n", want: "llm_max_budget_usd"},
		"llm huge budget":                {file: "llm_max_budget_usd: 101\n", want: "llm_max_budget_usd"},
		"llm nan budget":                 {env: map[string]string{"AUTOSRE_LLM_MAX_BUDGET_USD": "NaN"}, want: "llm_max_budget_usd"},
		"llm bad budget env":             {env: map[string]string{"AUTOSRE_LLM_MAX_BUDGET_USD": "$1"}, want: "AUTOSRE_LLM_MAX_BUDGET_USD"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := ""
			if tc.file != "" {
				p = writeFile(t, tc.file)
			}
			_, err := Load(p, env(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want mention of %q", err, tc.want)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "absent.yaml"), env(nil))
	if err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoggerHonoursFormatAndLevel(t *testing.T) {
	var buf bytes.Buffer
	cfg := Default()
	cfg.LogLevel = "warn"
	log, err := cfg.Logger(&buf)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("dropped")
	log.Warn("kept", "k", "v")
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("want one JSON line, got %q: %v", buf.String(), err)
	}
	if line["msg"] != "kept" || line["k"] != "v" {
		t.Fatalf("unexpected record %v", line)
	}

	buf.Reset()
	cfg.LogFormat = "text"
	log, err = cfg.Logger(&buf)
	if err != nil {
		t.Fatal(err)
	}
	log.Warn("plain")
	if !strings.Contains(buf.String(), "msg=plain") {
		t.Fatalf("want text handler output, got %q", buf.String())
	}
}

func TestInboxSettings(t *testing.T) {
	p := writeFile(t, "alertmanager_urls: [\"http://am-0:9093\"]\npoll_interval: 30s\npoll_timeout: 5s\nwebhook_max_body_bytes: 2048\npoll_receiver: autosre\n")
	cfg, err := Load(p, env(map[string]string{
		"AUTOSRE_WEBHOOK_TOKEN":     "0123456789abcdef",
		"AUTOSRE_ALERTMANAGER_URLS": " http://am-0:9093 , https://am-1:9093/prefix ,",
		"AUTOSRE_POLL_INTERVAL":     "2m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebhookToken != "0123456789abcdef" || cfg.WebhookMaxBodyBytes != 2048 || cfg.PollReceiver != "autosre" {
		t.Fatalf("inbox values not applied: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.AlertmanagerURLs, []string{"http://am-0:9093", "https://am-1:9093/prefix"}) {
		t.Fatalf("urls = %q", cfg.AlertmanagerURLs)
	}
	if cfg.PollInterval != 2*time.Minute || cfg.PollTimeout != 5*time.Second {
		t.Fatalf("poll durations = %s/%s", cfg.PollInterval, cfg.PollTimeout)
	}
}

func TestShortTokenErrorDoesNotEchoToken(t *testing.T) {
	_, err := Load("", env(map[string]string{"AUTOSRE_WEBHOOK_TOKEN": "s3cr3t-value"}))
	if err == nil || strings.Contains(err.Error(), "s3cr3t-value") {
		t.Fatalf("err = %v", err)
	}
}

func TestIncidentSettings(t *testing.T) {
	cfg, err := Load(writeFile(t, "incident_interval: 30s\n"), env(map[string]string{"AUTOSRE_INCIDENT_INTERVAL": "5s"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IncidentInterval != 5*time.Second {
		t.Fatalf("incident_interval = %s", cfg.IncidentInterval)
	}
}

// incident_cooldown is how long a fixed incident's alert must stay resolved before it is closed.
func TestIncidentCooldown(t *testing.T) {
	if d := Default().IncidentCooldown; d != time.Hour {
		t.Fatalf("default incident_cooldown = %s", d)
	}
	for v, want := range map[string]time.Duration{"30m": 30 * time.Minute, "0s": 0, "168h": 7 * 24 * time.Hour} {
		cfg, err := Load(writeFile(t, "incident_cooldown: "+v+"\n"), env(nil))
		if err != nil || cfg.IncidentCooldown != want {
			t.Fatalf("incident_cooldown %s: %s, %v", v, cfg.IncidentCooldown, err)
		}
	}
	cfg, err := Load(writeFile(t, "incident_cooldown: 30m\n"), env(map[string]string{"AUTOSRE_INCIDENT_COOLDOWN": "2h"}))
	if err != nil || cfg.IncidentCooldown != 2*time.Hour {
		t.Fatalf("env override: %s, %v", cfg.IncidentCooldown, err)
	}
	for _, bad := range []map[string]string{
		{"AUTOSRE_INCIDENT_COOLDOWN": "soon"},
		{"AUTOSRE_INCIDENT_COOLDOWN": "500ms"},
		{"AUTOSRE_INCIDENT_COOLDOWN": "300h"},
		{"AUTOSRE_INCIDENT_COOLDOWN": "-1m"},
	} {
		if _, err := Load("", env(bad)); err == nil || !strings.Contains(err.Error(), "INCIDENT_COOLDOWN") && !strings.Contains(err.Error(), "incident_cooldown") {
			t.Errorf("%v: err = %v", bad, err)
		}
	}
}

func TestIssuePollInterval(t *testing.T) {
	if d := Default().IssuePollInterval; d != 5*time.Minute {
		t.Fatalf("default issue_poll_interval = %s", d)
	}
	cfg, err := Load(writeFile(t, "issue_poll_interval: 3m\n"), env(map[string]string{"AUTOSRE_ISSUE_POLL_INTERVAL": "150s"}))
	if err != nil || cfg.IssuePollInterval != 150*time.Second {
		t.Fatalf("issue_poll_interval = %s, %v", cfg.IssuePollInterval, err)
	}
	for _, d := range []string{"100ms", "1s", "1m", "119s"} {
		if _, err := Load(writeFile(t, "issue_poll_interval: "+d+"\n"), env(nil)); err == nil || !strings.Contains(err.Error(), "at least 2m0s") {
			t.Fatalf("poll interval %s: %v", d, err)
		}
	}
	if cfg, err := Load(writeFile(t, "issue_poll_interval: 2m\n"), env(nil)); err != nil || cfg.IssuePollInterval != 2*time.Minute {
		t.Fatalf("two minute poll interval: %s, %v", cfg.IssuePollInterval, err)
	}
}

// A Secret written with a trailing newline must not become part of the bearer token.
func TestWebhookTokenIsTrimmed(t *testing.T) {
	cfg, err := Load("", env(map[string]string{"AUTOSRE_WEBHOOK_TOKEN": " 0123456789abcdef\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WebhookToken != "0123456789abcdef" {
		t.Fatalf("token = %q", cfg.WebhookToken)
	}
	cfg, err = Load("", env(map[string]string{"AUTOSRE_WEBHOOK_TOKEN": " \t\n"}))
	if err != nil || cfg.WebhookToken != "" {
		t.Fatalf("whitespace-only token must disable the webhook: %v %q", err, cfg.WebhookToken)
	}
}

func TestIssueSettings(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IssueMaxAttempts != 20 {
		t.Fatalf("default issue_max_attempts = %d", cfg.IssueMaxAttempts)
	}
	if cfg.IssuesEnabled() || cfg.APIToken != "" || !reflect.DeepEqual(cfg.AllowedTargets(), []provider.Target{{Provider: "github", Path: "IUCLabs/argocd-apps"}}) {
		t.Fatalf("defaults: enabled=%v allowed=%v", cfg.IssuesEnabled(), cfg.AllowedTargets())
	}
	p := writeFile(t, "github_app_id: \"123\"\ngithub_installation_id: 456\ngithub_private_key_file: /etc/autosre/app.pem\n"+
		"issue_allowed_repos:\n  github: [IUCLabs/autosre]\n  wiki: [sre/incidents]\nissue_private_repos:\n  github: [IUCLabs/puppet-prod]\n"+
		"issue_api_labels: [bug, enhancement]\nissue_interval: 1m\nissue_max_attempts: 5\n")
	cfg, err = Load(p, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.AllowedTargets(), []provider.Target{{Provider: "github", Path: "IUCLabs/autosre"}, {Provider: "wiki", Path: "sre/incidents"}}) ||
		!reflect.DeepEqual(cfg.PrivateTargets(), []provider.Target{{Provider: "github", Path: "IUCLabs/puppet-prod"}}) ||
		!reflect.DeepEqual(cfg.IssueAPILabels, []string{"bug", "enhancement"}) || cfg.IssueMaxAttempts != 5 {
		t.Fatalf("file targets: %v %v %v", cfg.AllowedTargets(), cfg.PrivateTargets(), cfg.IssueAPILabels)
	}
	cfg, err = Load(p, env(map[string]string{
		"AUTOSRE_ISSUE_ALLOWED_REPOS": " IUCLabs/argocd-apps , github:IUCLabs/vmalerts, wiki:sre/x ",
		"AUTOSRE_ISSUE_PRIVATE_REPOS": "wiki:sre/x",
		"AUTOSRE_ISSUE_API_LABELS":    " bug , priority/high",
		"AUTOSRE_API_TOKEN":           " 0123456789abcdef-api\n",
		"AUTOSRE_ISSUE_LABEL":         "alert",
		"AUTOSRE_GITHUB_TIMEOUT":      "20s",
		"AUTOSRE_ISSUE_MAX_ATTEMPTS":  " 7 ",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.IssuesEnabled() || cfg.GitHubInstallationID != 456 || cfg.IssueInterval != time.Minute || cfg.GitHubTimeout != 20*time.Second {
		t.Fatalf("file values not applied: %+v", cfg)
	}
	if !reflect.DeepEqual(cfg.IssueAllowedRepos, map[string][]string{"github": {"IUCLabs/argocd-apps", "IUCLabs/vmalerts"}, "wiki": {"sre/x"}}) ||
		!reflect.DeepEqual(cfg.IssuePrivateRepos, map[string][]string{"wiki": {"sre/x"}}) || !reflect.DeepEqual(cfg.IssueAPILabels, []string{"bug", "priority/high"}) ||
		cfg.IssueLabel != "alert" || cfg.APIToken != "0123456789abcdef-api" || cfg.IssueMaxAttempts != 7 {
		t.Fatalf("env values not applied: %+v", cfg)
	}
	cfg, err = Load("", env(map[string]string{"AUTOSRE_GITHUB_APP_ID": "Iv23liAbc", "AUTOSRE_GITHUB_INSTALLATION_ID": "7", "AUTOSRE_GITHUB_PRIVATE_KEY": "\n-----BEGIN RSA PRIVATE KEY-----\n"}))
	if err != nil || !cfg.IssuesEnabled() || strings.HasPrefix(cfg.GitHubPrivateKey, "\n") {
		t.Fatalf("env-only key with client ID rejected or untrimmed: %v", err)
	}
	cfg, err = Load("", env(map[string]string{"AUTOSRE_GITHUB_APP_ID": "Iv1.0123456789abcdef", "AUTOSRE_GITHUB_INSTALLATION_ID": "7", "AUTOSRE_GITHUB_PRIVATE_KEY": "pem", "AUTOSRE_ISSUE_LABEL": "sre, incident"}))
	if err != nil || cfg.GitHubAppID != "Iv1.0123456789abcdef" || cfg.IssueLabel != "sre, incident" {
		t.Fatalf("legacy client ID or comma label rejected: %v", err)
	}
	for _, id := range []string{strings.Repeat("1", 65), "Iv1/0123", "Iv1-0123"} {
		if _, err := Load("", env(map[string]string{"AUTOSRE_GITHUB_APP_ID": id, "AUTOSRE_GITHUB_INSTALLATION_ID": "7", "AUTOSRE_GITHUB_PRIVATE_KEY": "pem"})); err == nil || !strings.Contains(err.Error(), "github_app_id") {
			t.Errorf("app id %q: err = %v", id, err)
		}
	}
}

func TestGitHubKeyNeverInErrors(t *testing.T) {
	const secret = "-----BEGIN RSA PRIVATE KEY-----MIIsecret"
	_, err := Load("", env(map[string]string{"AUTOSRE_GITHUB_PRIVATE_KEY": secret}))
	if err == nil || strings.Contains(err.Error(), "MIIsecret") {
		t.Fatalf("err = %v", err)
	}
}

func TestExampleConfigLoads(t *testing.T) {
	if _, err := Load(filepath.Join("..", "..", "config.example.yaml"), env(nil)); err != nil {
		t.Fatal(err)
	}
}

// A file's allowlist replaces the default instead of merging into it, so the default repo cannot linger.
func TestAllowlistFileReplacesDefault(t *testing.T) {
	cfg, err := Load(writeFile(t, "issue_allowed_repos:\n  wiki: [sre/incidents]\n"), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.IssueAllowedRepos, map[string][]string{"wiki": {"sre/incidents"}}) {
		t.Fatalf("allowed = %v", cfg.IssueAllowedRepos)
	}
	cfg, err = Load(writeFile(t, "issue_allowed_repos: {}\n"), env(nil))
	if err != nil || len(cfg.AllowedTargets()) != 0 {
		t.Fatalf("empty allowlist: %v %v", err, cfg.AllowedTargets())
	}
}

func TestAPIActors(t *testing.T) {
	p := writeFile(t, "api_actors:\n  - name: ben\n    class: human\n    approver: true\n  - name: investigator\n    class: llm\n")
	cfg, err := Load(p, env(map[string]string{
		"AUTOSRE_API_TOKEN_BEN":          " 0123456789abcdef-ben\n",
		"AUTOSRE_API_TOKEN_INVESTIGATOR": "0123456789abcdef-llm",
		"AUTOSRE_API_TOKEN":              "0123456789abcdef-api",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]auth.Actor{
		"0123456789abcdef-ben": {Name: "ben", Class: auth.ClassHuman, Approver: true},
		"0123456789abcdef-llm": {Name: "investigator", Class: auth.ClassLLM},
		"0123456789abcdef-api": {Name: LegacyAPIActor, Class: auth.ClassLLM},
	}
	if got := cfg.APITokens(); !reflect.DeepEqual(got, want) {
		t.Fatalf("tokens = %v", got)
	}
	cfg, err = Load(p, env(map[string]string{
		"AUTOSRE_API_ACTORS":           "sam:human, patrol-bot:llm ,ann:human:approver",
		"AUTOSRE_API_TOKEN_SAM":        "0123456789abcdef-sam",
		"AUTOSRE_API_TOKEN_PATROL_BOT": "0123456789abcdef-bot",
		"AUTOSRE_API_TOKEN_ANN":        "0123456789abcdef-ann",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.APIActors, []APIActor{{Name: "sam", Class: "human"}, {Name: "patrol-bot", Class: "llm"}, {Name: "ann", Class: "human", Approver: true}}) || len(cfg.APITokens()) != 3 {
		t.Fatalf("env actors = %+v", cfg.APIActors)
	}
	if def, _ := Load("", env(nil)); len(def.APITokens()) != 0 {
		t.Fatal("tokens with nothing configured")
	}
}

func TestAPIActorsInvalid(t *testing.T) {
	tok := map[string]string{"AUTOSRE_API_TOKEN_BEN": "0123456789abcdef-ben"}
	cases := map[string]struct {
		file string
		env  map[string]string
		want string
	}{
		"missing token":   {file: "api_actors: [{name: ben, class: human}]\n", want: "AUTOSRE_API_TOKEN_BEN"},
		"short token":     {file: "api_actors: [{name: ben, class: human}]\n", env: map[string]string{"AUTOSRE_API_TOKEN_BEN": "short"}, want: "AUTOSRE_API_TOKEN_BEN"},
		"system class":    {file: "api_actors: [{name: ben, class: system}]\n", env: tok, want: "api_actors[0]"},
		"llm approver":    {file: "api_actors: [{name: ben, class: llm, approver: true}]\n", env: tok, want: "api_actors[0]"},
		"bad name":        {file: "api_actors: [{name: Ben, class: human}]\n", env: tok, want: "api_actors[0]"},
		"reserved name":   {file: "api_actors: [{name: api, class: human}]\n", env: map[string]string{"AUTOSRE_API_TOKEN_API": "0123456789abcdef-api"}, want: "api_actors[0]"},
		"repeated name":   {file: "api_actors: [{name: ben, class: human}, {name: ben, class: llm}]\n", env: tok, want: "api_actors[1]"},
		"shared token":    {file: "api_actors: [{name: ben, class: human}]\n", env: map[string]string{"AUTOSRE_API_TOKEN_BEN": "0123456789abcdef-api", "AUTOSRE_API_TOKEN": "0123456789abcdef-api"}, want: "differ"},
		"unknown key":     {file: "api_actors: [{name: ben, class: human, admin: true}]\n", env: tok, want: "admin"},
		"bad env entry":   {env: map[string]string{"AUTOSRE_API_ACTORS": "ben"}, want: "AUTOSRE_API_ACTORS"},
		"bad env flag":    {env: map[string]string{"AUTOSRE_API_ACTORS": "ben:human:admin"}, want: "AUTOSRE_API_ACTORS"},
		"env llm approve": {env: map[string]string{"AUTOSRE_API_ACTORS": "ben:llm:approver", "AUTOSRE_API_TOKEN_BEN": "0123456789abcdef-ben"}, want: "approver"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := ""
			if tc.file != "" {
				p = writeFile(t, tc.file)
			}
			_, err := Load(p, env(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want mention of %q", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), "0123456789abcdef") {
				t.Fatalf("error quotes a token: %v", err)
			}
		})
	}
}

const issuer = "https://identity.unkin.net/application/o/autosre/"

func TestOIDCSettings(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, "api_actors: [{name: wiki, class: delegate}]\noidc_issuer_url: "+issuer+"\noidc_audience: autosre\noidc_user_group: akP-autosre-user\noidc_approver_group: akP-autosre-approver\n")
	cfg, err := Load(p, env(map[string]string{"AUTOSRE_API_TOKEN_WIKI": "0123456789abcdef-wiki", "AUTOSRE_OIDC_CA_FILE": ca}))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.OIDCEnabled() || cfg.OIDCGroupsClaim != "ak_groups" || cfg.OIDCApproverGroup != "akP-autosre-approver" || cfg.OIDCCAFile != ca {
		t.Fatalf("cfg = %+v", cfg)
	}
	if got := cfg.APITokens()["0123456789abcdef-wiki"]; got != (auth.Actor{Name: "wiki", Class: auth.ClassDelegate}) {
		t.Fatalf("delegate actor = %+v", got)
	}
	cfg, err = Load("", env(map[string]string{
		"AUTOSRE_API_ACTORS":        "wiki:delegate",
		"AUTOSRE_API_TOKEN_WIKI":    "0123456789abcdef-wiki",
		"AUTOSRE_OIDC_ISSUER_URL":   issuer,
		"AUTOSRE_OIDC_AUDIENCE":     "autosre",
		"AUTOSRE_OIDC_USER_GROUP":   "users",
		"AUTOSRE_OIDC_GROUPS_CLAIM": "groups",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OIDCIssuerURL != issuer || cfg.OIDCGroupsClaim != "groups" || cfg.OIDCUserGroup != "users" || cfg.OIDCApproverGroup != "" {
		t.Fatalf("env cfg = %+v", cfg)
	}
}

func TestOIDCInvalid(t *testing.T) {
	full := map[string]string{"AUTOSRE_OIDC_ISSUER_URL": issuer, "AUTOSRE_OIDC_AUDIENCE": "autosre", "AUTOSRE_OIDC_USER_GROUP": "users"}
	with := func(kv ...string) map[string]string {
		m := maps.Clone(full)
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	cases := map[string]struct {
		file string
		env  map[string]string
		want string
	}{
		"delegate without oidc": {file: "api_actors: [{name: wiki, class: delegate}]\n", env: map[string]string{"AUTOSRE_API_TOKEN_WIKI": "0123456789abcdef-wiki"}, want: "delegate"},
		"delegate approver":     {file: "api_actors: [{name: wiki, class: delegate, approver: true}]\n", env: with("AUTOSRE_API_TOKEN_WIKI", "0123456789abcdef-wiki"), want: "approver"},
		"audience alone":        {env: map[string]string{"AUTOSRE_OIDC_AUDIENCE": "autosre"}, want: "oidc_issuer_url"},
		"ca file alone":         {file: "oidc_ca_file: /etc/ca.pem\n", want: "oidc_issuer_url"},
		"http issuer":           {env: with("AUTOSRE_OIDC_ISSUER_URL", "http://identity.unkin.net/application/o/autosre/"), want: "https"},
		"issuer with query":     {env: with("AUTOSRE_OIDC_ISSUER_URL", issuer+"?x=1"), want: "oidc_issuer_url"},
		"no audience":           {file: "oidc_issuer_url: " + issuer + "\noidc_user_group: users\n", want: "oidc_audience"},
		"no user group":         {file: "oidc_issuer_url: " + issuer + "\noidc_audience: autosre\n", want: "oidc_user_group"},
		"empty groups claim":    {file: "oidc_groups_claim: \"\"\n", env: full, want: "oidc_groups_claim"},
		"missing ca file":       {env: with("AUTOSRE_OIDC_CA_FILE", "/nonexistent/ca.pem"), want: "oidc_ca_file"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := ""
			if tc.file != "" {
				p = writeFile(t, tc.file)
			}
			_, err := Load(p, env(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want mention of %q", err, tc.want)
			}
		})
	}
}

func TestWikiSettings(t *testing.T) {
	tokFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokFile, []byte("  0123456789abcdef-wiki\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "csrf")
	if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef-csrf\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(writeFile(t, "wiki_api_url: http://autosre.autosre.svc:8080\nwiki_api_token_file: /nope\nwiki_csrf_key_file: /nope\n"), env(map[string]string{
		"AUTOSRE_WIKI_API_TOKEN_FILE": tokFile,
		"AUTOSRE_WIKI_API_TIMEOUT":    "20s",
		"AUTOSRE_WIKI_CSRF_KEY_FILE":  keyFile,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.WikiAPIURL != "http://autosre.autosre.svc:8080" || cfg.WikiAPITokenFile != tokFile || cfg.WikiAPITimeout != 20*time.Second || cfg.WikiCSRFKeyFile != keyFile {
		t.Fatalf("cfg = %+v", cfg)
	}
	if err := cfg.ValidateWiki(); err != nil {
		t.Fatal(err)
	}
	if tok, err := cfg.WikiAPIToken(); err != nil || tok != "0123456789abcdef-wiki" {
		t.Fatalf("token = %q, %v", tok, err)
	}
	if key, err := cfg.WikiCSRFKey(); err != nil || string(key) != "0123456789abcdef0123456789abcdef-csrf" {
		t.Fatalf("csrf key = %q, %v", key, err)
	}
	if def := Default(); def.WikiAPITimeout != 10*time.Second || def.ValidateWiki() == nil {
		t.Fatalf("defaults: %+v", def)
	}
}

func TestWikiInvalid(t *testing.T) {
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"ftp url":         {env: map[string]string{"AUTOSRE_WIKI_API_URL": "ftp://autosre"}, want: "wiki_api_url"},
		"url credentials": {env: map[string]string{"AUTOSRE_WIKI_API_URL": "http://u:p@autosre"}, want: "wiki_api_url"},
		"url query":       {env: map[string]string{"AUTOSRE_WIKI_API_URL": "http://autosre/?x=1"}, want: "wiki_api_url"},
		"short timeout":   {env: map[string]string{"AUTOSRE_WIKI_API_TIMEOUT": "500ms"}, want: "wiki_api_timeout"},
		"long timeout":    {env: map[string]string{"AUTOSRE_WIKI_API_TIMEOUT": "2m"}, want: "wiki_api_timeout"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Load("", env(tc.env)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want mention of %q", err, tc.want)
			}
		})
	}
	cfg := Default()
	cfg.WikiAPIURL = "http://autosre"
	if err := cfg.ValidateWiki(); err == nil || !strings.Contains(err.Error(), "wiki_api_token_file") {
		t.Fatalf("missing token file: %v", err)
	}
	cfg.WikiAPITokenFile = "/token"
	if err := cfg.ValidateWiki(); err == nil || !strings.Contains(err.Error(), "wiki_csrf_key_file") {
		t.Fatalf("missing csrf key file: %v", err)
	}
}

func TestWikiCSRFKeyNeverInErrors(t *testing.T) {
	dir := t.TempDir()
	cfg := Default()
	for name, body := range map[string]string{"short": "secret-short-key", "two": "0123456789abcdef0123456789abcdef secret-other"} {
		cfg.WikiCSRFKeyFile = filepath.Join(dir, name)
		if err := os.WriteFile(cfg.WikiCSRFKeyFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := cfg.WikiCSRFKey()
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	cfg.WikiCSRFKeyFile = filepath.Join(dir, "missing")
	if _, err := cfg.WikiCSRFKey(); err == nil {
		t.Fatal("read a missing file")
	}
}

func TestWikiTokenNeverInErrors(t *testing.T) {
	dir := t.TempDir()
	cfg := Default()
	for name, body := range map[string]string{"short": "secret-x", "two": "0123456789abcdef-wiki other-secret-token"} {
		cfg.WikiAPITokenFile = filepath.Join(dir, name)
		if err := os.WriteFile(cfg.WikiAPITokenFile, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := cfg.WikiAPIToken()
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
	cfg.WikiAPITokenFile = filepath.Join(dir, "missing")
	if _, err := cfg.WikiAPIToken(); err == nil {
		t.Fatal("read a missing file")
	}
}

func TestLeaderSettings(t *testing.T) {
	p := writeFile(t, "leader_election: enabled\nleader_election_lease: autosre-test\nleader_election_namespace: sre\n")
	cfg, err := Load(p, env(map[string]string{
		"AUTOSRE_LEADER_ELECTION": "disabled",
		"AUTOSRE_POD_NAME":        " autosre-7d9f-abcde\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LeaderElection != "disabled" || cfg.LeaderElectionLease != "autosre-test" || cfg.LeaderElectionNamespace != "sre" || cfg.PodName != "autosre-7d9f-abcde" {
		t.Fatalf("leader values not applied: %+v", cfg)
	}
	d := Default()
	if d.LeaderElection != "auto" || d.LeaderElectionLease != "autosre" || d.LeaderElectionNamespace != "" {
		t.Fatalf("leader defaults = %q %q %q", d.LeaderElection, d.LeaderElectionLease, d.LeaderElectionNamespace)
	}
}

func TestStormAndBreakerSettings(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StormWindow != 10*time.Minute || cfg.StormRuleLimit != 5 || cfg.StormGlobalLimit != 20 || cfg.IssueBreakerFailures != 5 || cfg.IssueBreakerCooldown != 5*time.Minute {
		t.Fatalf("defaults = %s %d %d %d %s", cfg.StormWindow, cfg.StormRuleLimit, cfg.StormGlobalLimit, cfg.IssueBreakerFailures, cfg.IssueBreakerCooldown)
	}
	file := "storm_window: 30m\nstorm_rule_limit: 3\nstorm_global_limit: 50\nissue_breaker_failures: 8\nissue_breaker_cooldown: 2m\n"
	cfg, err = Load(writeFile(t, file), env(map[string]string{
		"AUTOSRE_STORM_WINDOW":           "15m",
		"AUTOSRE_STORM_RULE_LIMIT":       "4",
		"AUTOSRE_STORM_GLOBAL_LIMIT":     "40",
		"AUTOSRE_ISSUE_BREAKER_FAILURES": " 9 ",
		"AUTOSRE_ISSUE_BREAKER_COOLDOWN": "90s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StormWindow != 15*time.Minute || cfg.StormRuleLimit != 4 || cfg.StormGlobalLimit != 40 || cfg.IssueBreakerFailures != 9 || cfg.IssueBreakerCooldown != 90*time.Second {
		t.Fatalf("env not applied: %+v", cfg)
	}
}

func TestStormAndBreakerInvalid(t *testing.T) {
	cases := map[string]struct {
		file string
		env  map[string]string
		want string
	}{
		"short window":     {file: "storm_window: 30s\n", want: "storm_window"},
		"long window":      {file: "storm_window: 48h\n", want: "storm_window"},
		"zero rule limit":  {file: "storm_rule_limit: 0\n", want: "storm_rule_limit"},
		"rule over global": {file: "storm_rule_limit: 30\nstorm_global_limit: 20\n", want: "storm_rule_limit"},
		"zero global":      {file: "storm_global_limit: 0\n", want: "storm_global_limit"},
		"huge global":      {file: "storm_global_limit: 100000\n", want: "storm_global_limit"},
		"bad limit env":    {env: map[string]string{"AUTOSRE_STORM_RULE_LIMIT": "many"}, want: "AUTOSRE_STORM_RULE_LIMIT"},
		"bad window env":   {env: map[string]string{"AUTOSRE_STORM_WINDOW": "soon"}, want: "AUTOSRE_STORM_WINDOW"},
		"zero failures":    {file: "issue_breaker_failures: 0\n", want: "issue_breaker_failures"},
		"many failures":    {file: "issue_breaker_failures: 1000\n", want: "issue_breaker_failures"},
		"bad failures env": {env: map[string]string{"AUTOSRE_ISSUE_BREAKER_FAILURES": "x"}, want: "AUTOSRE_ISSUE_BREAKER_FAILURES"},
		"ms cooldown":      {file: "issue_breaker_cooldown: 500ms\n", want: "issue_breaker_cooldown"},
		"long cooldown":    {file: "issue_breaker_cooldown: 2h\n", want: "issue_breaker_cooldown"},
		"bad cooldown env": {env: map[string]string{"AUTOSRE_ISSUE_BREAKER_COOLDOWN": "soon"}, want: "AUTOSRE_ISSUE_BREAKER_COOLDOWN"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			path := ""
			if c.file != "" {
				path = writeFile(t, c.file)
			}
			_, err := Load(path, env(c.env))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

func TestLLMSettings(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cfg.LLMCommand, " ") != "claude -p --output-format json" || cfg.LLMModel != "" || cfg.LLMTimeout != 5*time.Minute || cfg.LLMMaxTurns != 0 || cfg.LLMMaxBudgetUSD != 0 {
		t.Fatalf("defaults: %+v", cfg)
	}

	p := writeFile(t, "llm_command: [ccproxy, key, exec, --, claude, -p, --output-format, json, --append-system-prompt, \"be brief\"]\nllm_model: claude-sonnet-5-5\nllm_timeout: 2m\nllm_max_turns: 4\nllm_max_budget_usd: 0.25\n")
	cfg, err = Load(p, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"ccproxy", "key", "exec", "--", "claude", "-p", "--output-format", "json", "--append-system-prompt", "be brief"}
	if !reflect.DeepEqual(cfg.LLMCommand, want) || cfg.LLMModel != "claude-sonnet-5-5" || cfg.LLMTimeout != 2*time.Minute || cfg.LLMMaxTurns != 4 || cfg.LLMMaxBudgetUSD != 0.25 {
		t.Fatalf("file: %+v", cfg)
	}

	cfg, err = Load(p, env(map[string]string{
		"AUTOSRE_LLM_COMMAND":        `["claude", "-p", "--output-format=json", "--append-system-prompt", "be brief, cite evidence"]`,
		"AUTOSRE_LLM_MODEL":          " opus ",
		"AUTOSRE_LLM_TIMEOUT":        "30s",
		"AUTOSRE_LLM_MAX_TURNS":      "2",
		"AUTOSRE_LLM_MAX_BUDGET_USD": "0.1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.LLMCommand) != 5 || cfg.LLMCommand[4] != "be brief, cite evidence" || cfg.LLMModel != "opus" || cfg.LLMTimeout != 30*time.Second || cfg.LLMMaxTurns != 2 || cfg.LLMMaxBudgetUSD != 0.1 {
		t.Fatalf("env: %+v", cfg)
	}

	cfg, err = Load(p, env(map[string]string{"AUTOSRE_LLM_MODEL": "  \t", "AUTOSRE_LLM_MAX_BUDGET_USD": " \t "}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLMModel != "claude-sonnet-5-5" {
		t.Fatalf("blank AUTOSRE_LLM_MODEL replaced the file's model: %q", cfg.LLMModel)
	}
	if cfg.LLMMaxBudgetUSD != 0.25 {
		t.Fatalf("blank AUTOSRE_LLM_MAX_BUDGET_USD replaced the file's budget: %v", cfg.LLMMaxBudgetUSD)
	}

	cfg, err = Load(p, env(map[string]string{"AUTOSRE_LLM_MAX_BUDGET_USD": " 0.5\n"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLMMaxBudgetUSD != 0.5 {
		t.Fatalf("padded AUTOSRE_LLM_MAX_BUDGET_USD: %v", cfg.LLMMaxBudgetUSD)
	}

	cfg, err = Load(p, env(map[string]string{"AUTOSRE_LLM_MAX_TURNS": "0", "AUTOSRE_LLM_MAX_BUDGET_USD": "0"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LLMMaxTurns != 0 || cfg.LLMMaxBudgetUSD != 0 {
		t.Fatalf("explicit 0 env must lift the file's caps: turns %d budget %v", cfg.LLMMaxTurns, cfg.LLMMaxBudgetUSD)
	}

	cfg, err = Load(writeFile(t, "llm_max_turns: 100\nllm_max_budget_usd: 100\n"), env(nil))
	if err != nil || cfg.LLMMaxTurns != 100 || cfg.LLMMaxBudgetUSD != 100 {
		t.Fatalf("upper bounds: turns %d budget %v: %v", cfg.LLMMaxTurns, cfg.LLMMaxBudgetUSD, err)
	}
}

func TestLLMTools(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil || cfg.LLMTools != "default" {
		t.Fatalf("default: %q %v", cfg.LLMTools, err)
	}
	off := writeFile(t, "llm_tools: \"\"\n")
	if cfg, err = Load(off, env(nil)); err != nil || cfg.LLMTools != "" {
		t.Fatalf("file off: %q %v", cfg.LLMTools, err)
	}
	if cfg, err = Load(writeFile(t, "llm_tools: \" Bash,Read \"\n"), env(nil)); err != nil || cfg.LLMTools != "Bash,Read" {
		t.Fatalf("file value not trimmed: %q %v", cfg.LLMTools, err)
	}
	some := writeFile(t, "llm_tools: Bash,Read\n")
	if cfg, err = Load(some, env(nil)); err != nil || cfg.LLMTools != "Bash,Read" {
		t.Fatalf("file list: %q %v", cfg.LLMTools, err)
	}
	if cfg, err = Load(some, env(map[string]string{"AUTOSRE_LLM_TOOLS": ""})); err != nil || cfg.LLMTools != "" {
		t.Fatalf("empty env must turn tools off: %q %v", cfg.LLMTools, err)
	}
	if cfg, err = Load(off, env(map[string]string{"AUTOSRE_LLM_TOOLS": " default "})); err != nil || cfg.LLMTools != "default" {
		t.Fatalf("env on: %q %v", cfg.LLMTools, err)
	}
}

// Editing one config's command must not reach the shared default.
func TestLLMDefaultCommandNotShared(t *testing.T) {
	a := Default()
	a.LLMCommand[0] = "changed"
	if Default().LLMCommand[0] != "claude" {
		t.Fatal("Default shares its llm_command slice")
	}
}

const agentYAML = `agent_image: example.org/autosre:v1
agent_api_url: http://autosre.autosre.svc:8080
agent_token_secret: autosre-agent-token
ccproxy_image: ghcr.io/iuclabs/ccproxy:v0.1.0
ccproxy_url: https://ccproxy.example.org
ccproxy_role: autosre
ccproxy_vault_addr: https://vault.example.org
api_actors: [{name: autosre-agent, class: llm}]
`

const agentToken = "AUTOSRE_API_TOKEN_AUTOSRE_AGENT"

func agentEnv(m map[string]string) func(string) (string, bool) {
	out := map[string]string{agentToken: "0123456789abcdef0123"}
	for k, v := range m {
		out[k] = v
	}
	return env(out)
}

func TestAgentSettings(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentEnabled() || cfg.AgentMaxConcurrent != 3 || cfg.AgentTimeout != 15*time.Minute || cfg.AgentInterval != 30*time.Second ||
		cfg.AgentMaxIncidentAge != 24*time.Hour || cfg.AgentActor != "autosre-agent" || cfg.AgentServiceAccount != "autosre-agent" ||
		cfg.CCProxyOIDCRole != "ccproxy" || cfg.CCProxyVaultK8sMount != "kubernetes" || cfg.CCProxyVaultK8sRole != "autosre-agent" {
		t.Fatalf("defaults: %+v", cfg)
	}

	p := writeFile(t, agentYAML+"agent_max_concurrent: 5\nagent_timeout: 20m\nagent_cpu_limit: \"2\"\n")
	cfg, err = Load(p, agentEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.AgentEnabled() || cfg.AgentMaxConcurrent != 5 || cfg.AgentTimeout != 20*time.Minute {
		t.Fatalf("file: %+v", cfg)
	}
	spec, err := cfg.AgentSpec("autosre")
	if err != nil || spec.Namespace != "autosre" || spec.Image != "example.org/autosre:v1" || spec.CCProxyRole != "autosre" || spec.LLMTools != "default" ||
		spec.VaultAddr != "https://vault.example.org" || spec.LLMTimeout != 5*time.Minute || spec.LLMMaxTurns != 0 || spec.LLMMaxBudgetUSD != 0 || spec.Resources.Limits.Cpu().String() != "2" {
		t.Fatalf("spec: %+v %v", spec, err)
	}

	cfg, err = Load(p, agentEnv(map[string]string{
		"AUTOSRE_AGENT_IMAGE":             "example.org/autosre:v2",
		"AUTOSRE_AGENT_MAX_CONCURRENT":    "1",
		"AUTOSRE_AGENT_TIMEOUT":           "30m",
		"AUTOSRE_AGENT_INTERVAL":          "1m",
		"AUTOSRE_AGENT_MAX_INCIDENT_AGE":  "2h",
		"AUTOSRE_AGENT_TOKEN_SECRET":      "other",
		"AUTOSRE_AGENT_MEMORY_LIMIT":      "2Gi",
		"AUTOSRE_CCPROXY_ROLE":            " r2 ",
		"AUTOSRE_CCPROXY_VAULT_K8S_ROLE":  "k2",
		"AUTOSRE_CCPROXY_VAULT_K8S_MOUNT": "kube",
		"AUTOSRE_CCPROXY_OIDC_ROLE":       "o2",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AgentImage != "example.org/autosre:v2" || cfg.AgentMaxConcurrent != 1 || cfg.AgentTimeout != 30*time.Minute || cfg.AgentInterval != time.Minute ||
		cfg.AgentMaxIncidentAge != 2*time.Hour || cfg.AgentTokenSecret != "other" || cfg.AgentMemoryLimit != "2Gi" || cfg.CCProxyRole != "r2" ||
		cfg.CCProxyVaultK8sRole != "k2" || cfg.CCProxyVaultK8sMount != "kube" || cfg.CCProxyOIDCRole != "o2" {
		t.Fatalf("env: %+v", cfg)
	}

	p = writeFile(t, "agent_image: example.org/autosre:v1\n"+
		"agent_api_url: http://a\nagent_token_secret: s\nccproxy_image: i\nccproxy_url: https://c\nccproxy_role: r\nccproxy_vault_addr: https://v\nagent_actor: api\n")
	if _, err := Load(p, env(map[string]string{"AUTOSRE_API_TOKEN": "0123456789abcdef0123"})); err != nil {
		t.Fatalf("the legacy api actor is an llm: %v", err)
	}
	if _, err := Load(p, env(nil)); err == nil || !strings.Contains(err.Error(), "AUTOSRE_API_TOKEN") {
		t.Fatalf("the legacy api actor without AUTOSRE_API_TOKEN: %v", err)
	}
	if _, err := Load(writeFile(t, "agent_actor: api\n"), env(nil)); err != nil {
		t.Fatalf("no token is needed while the agent is off: %v", err)
	}
}

func TestAgentPersonaURL(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil || cfg.AgentPersonaURL != "" {
		t.Fatalf("default persona url %q: %v", cfg.AgentPersonaURL, err)
	}
	cfg, err = Load(writeFile(t, agentYAML+"agent_persona_url: https://example.com/personas/sre.md\n"), agentEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	spec, err := cfg.AgentSpec("autosre")
	if err != nil || spec.PersonaURL != "https://example.com/personas/sre.md" {
		t.Fatalf("spec persona %q: %v", spec.PersonaURL, err)
	}
	for _, u := range []string{"https://example.com/p.md", "http://persona.example.svc/p.md?ref=main"} {
		cfg, err := Load("", env(map[string]string{"AUTOSRE_AGENT_PERSONA_URL": u}))
		if err != nil || cfg.AgentPersonaURL != u {
			t.Errorf("%s: %q %v", u, cfg.AgentPersonaURL, err)
		}
	}
	for name, u := range map[string]string{
		"relative":    "/personas/p.md",
		"ftp":         "ftp://example.com/p.md",
		"file":        "file:///etc/passwd",
		"no host":     "https:///p.md",
		"credentials": "https://user:pass@example.com/p.md",
		"fragment":    "https://example.com/p.md#x",
		"too long":    "https://example.com/" + strings.Repeat("a", 2048),
	} {
		if _, err := Load("", env(map[string]string{"AUTOSRE_AGENT_PERSONA_URL": u})); err == nil || !strings.Contains(err.Error(), "agent_persona_url") {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestAgentInvalid(t *testing.T) {
	if _, err := Load(writeFile(t, agentYAML), agentEnv(nil)); err != nil {
		t.Fatalf("base config: %v", err)
	}
	for name, extra := range map[string]string{
		"no api url":          "agent_api_url: \"\"\n",
		"api url query":       "agent_api_url: http://a/?x=1\n",
		"no secret":           "agent_token_secret: \"\"\n",
		"no ccproxy image":    "ccproxy_image: \"\"\n",
		"image space":         "agent_image: \"a b\"\n",
		"no ccproxy url":      "ccproxy_url: \"\"\n",
		"no role":             "ccproxy_role: \"\"\n",
		"http vault":          "ccproxy_vault_addr: http://vault\n",
		"human actor":         "api_actors: [{name: autosre-agent, class: human}]\n",
		"unknown actor":       "agent_actor: nobody\n",
		"system actor":        "agent_actor: autosre\n",
		"zero concurrency":    "agent_max_concurrent: 0\n",
		"huge concurrency":    "agent_max_concurrent: 51\n",
		"short timeout":       "agent_timeout: 30s\n",
		"timeout below llm":   "agent_timeout: 5m\n",
		"short interval":      "agent_interval: 10ms\n",
		"short age":           "agent_max_incident_age: 1s\n",
		"bad quantity":        "agent_cpu_request: lots\n",
		"request above limit": "agent_memory_request: 4Gi\n",
		"bad sa":              "agent_service_account: Bad_SA\n",
		"bad vault role":      "ccproxy_vault_k8s_role: \"a b\"\n",
	} {
		body := agentYAML
		key := extra[:strings.Index(extra, ":")]
		var kept []string
		for _, l := range strings.Split(body, "\n") {
			if !strings.HasPrefix(l, key+":") {
				kept = append(kept, l)
			}
		}
		p := writeFile(t, strings.Join(kept, "\n")+extra)
		if _, err := Load(p, agentEnv(nil)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Load("", env(map[string]string{"AUTOSRE_AGENT_MAX_CONCURRENT": "x"})); err == nil {
		t.Error("bad env int accepted")
	}
	if _, err := Load("", env(map[string]string{"AUTOSRE_AGENT_TIMEOUT": "15"})); err == nil {
		t.Error("bad env duration accepted")
	}
}

func TestGroupSettings(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GroupEnabled || cfg.GroupJoinWindow != 24*time.Hour || cfg.GroupMaxSize != 100 || cfg.GroupSettle != 2*time.Minute || cfg.GroupRules != nil {
		t.Fatalf("defaults = %+v", cfg)
	}
	if want := []string{"instance", "host", "hostname", "node", "pod", "container", "endpoint"}; !reflect.DeepEqual(cfg.GroupIgnoreLabels, want) {
		t.Fatalf("group_ignore_labels = %v, want %v", cfg.GroupIgnoreLabels, want)
	}
	file := "group_enabled: true\ngroup_ignore_labels: [instance]\ngroup_join_window: 1h\ngroup_max_size: 10\ngroup_settle: 30s\n" +
		"group_rules:\n  DnsUpdaterZoneUpdateFailing:\n    ignore: [zone]\n  Watchdog:\n    disabled: true\n  HostDown:\n    by: [job]\n"
	cfg, err = Load(writeFile(t, file), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	wantRules := map[string]incident.GroupRule{
		"DnsUpdaterZoneUpdateFailing": {Ignore: []string{"zone"}},
		"Watchdog":                    {Disabled: true},
		"HostDown":                    {By: []string{"job"}},
	}
	if !cfg.GroupEnabled || !reflect.DeepEqual(cfg.GroupIgnoreLabels, []string{"instance"}) || cfg.GroupJoinWindow != time.Hour || cfg.GroupMaxSize != 10 || cfg.GroupSettle != 30*time.Second || !reflect.DeepEqual(cfg.GroupRules, wantRules) {
		t.Fatalf("file not applied: %+v", cfg)
	}
	if gc := cfg.GroupConfig(); !reflect.DeepEqual(gc.Rules, wantRules) || !reflect.DeepEqual(gc.IgnoreLabels, []string{"instance"}) {
		t.Fatalf("GroupConfig = %+v", gc)
	}
	cfg, err = Load(writeFile(t, file), env(map[string]string{
		"AUTOSRE_GROUP_ENABLED":       "false",
		"AUTOSRE_GROUP_IGNORE_LABELS": "host, pod",
		"AUTOSRE_GROUP_RULES":         `{"Watchdog":{"disabled":true}}`,
		"AUTOSRE_GROUP_JOIN_WINDOW":   "2h",
		"AUTOSRE_GROUP_MAX_SIZE":      " 50 ",
		"AUTOSRE_GROUP_SETTLE":        "5m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GroupEnabled || !reflect.DeepEqual(cfg.GroupIgnoreLabels, []string{"host", "pod"}) || cfg.GroupJoinWindow != 2*time.Hour || cfg.GroupMaxSize != 50 || cfg.GroupSettle != 5*time.Minute ||
		!reflect.DeepEqual(cfg.GroupRules, map[string]incident.GroupRule{"Watchdog": {Disabled: true}}) {
		t.Fatalf("env not applied: %+v", cfg)
	}
}

func TestGroupBoundaries(t *testing.T) {
	cfg, err := Load(writeFile(t, "group_join_window: 1m\ngroup_settle: 59s\n"), env(map[string]string{
		"AUTOSRE_GROUP_RULES": "{\"A\":{\"disabled\":true}}\n \t",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GroupSettle != 59*time.Second || !reflect.DeepEqual(cfg.GroupRules, map[string]incident.GroupRule{"A": {Disabled: true}}) {
		t.Fatalf("boundaries not applied: %+v", cfg)
	}
}

func TestGroupDefaultIgnoreNotShared(t *testing.T) {
	cfg := Default()
	cfg.GroupIgnoreLabels[0] = "changed"
	if incident.DefaultGroupIgnoreLabels[0] != "instance" || Default().GroupIgnoreLabels[0] != "instance" {
		t.Fatal("Default shares the package ignore list")
	}
}

func TestGroupInvalid(t *testing.T) {
	cases := map[string]struct {
		file string
		env  map[string]string
		want string
	}{
		"by and ignore":        {file: "group_rules:\n  X:\n    by: [a]\n    ignore: [b]\n", want: "group_rules[X]"},
		"by and disabled":      {file: "group_rules:\n  X:\n    by: [a]\n    disabled: true\n", want: "group_rules[X]"},
		"empty rule":           {file: "group_rules:\n  X: {}\n", want: "group_rules[X]"},
		"disabled false only":  {file: "group_rules:\n  X:\n    disabled: false\n", want: "group_rules[X]"},
		"bad by label":         {file: "group_rules:\n  X:\n    by: [bad-name]\n", want: "group_rules[X]"},
		"unknown rule key":     {file: "group_rules:\n  X:\n    group_by: [a]\n", want: "group_by"},
		"blank alertname":      {file: "group_rules:\n  \" \":\n    disabled: true\n", want: "group_rules keys"},
		"bad ignore label":     {file: "group_ignore_labels: [\"0x\"]\n", want: "group_ignore_labels[0]"},
		"ignore alertname":     {file: "group_ignore_labels: [host, alertname]\n", want: "group_ignore_labels[1]"},
		"bad ignore env":       {env: map[string]string{"AUTOSRE_GROUP_IGNORE_LABELS": "host,a.b"}, want: "group_ignore_labels[1]"},
		"short join":           {file: "group_join_window: 30s\n", want: "group_join_window"},
		"long join":            {file: "group_join_window: 200h\n", want: "group_join_window"},
		"size one":             {file: "group_max_size: 1\n", want: "group_max_size"},
		"huge size":            {file: "group_max_size: 100000\n", want: "group_max_size"},
		"zero settle":          {file: "group_settle: 0s\n", want: "group_settle"},
		"long settle":          {file: "group_settle: 2h\n", want: "group_settle"},
		"bad enabled env":      {env: map[string]string{"AUTOSRE_GROUP_ENABLED": "maybe"}, want: "AUTOSRE_GROUP_ENABLED"},
		"bad size env":         {env: map[string]string{"AUTOSRE_GROUP_MAX_SIZE": "lots"}, want: "AUTOSRE_GROUP_MAX_SIZE"},
		"bad join env":         {env: map[string]string{"AUTOSRE_GROUP_JOIN_WINDOW": "soon"}, want: "AUTOSRE_GROUP_JOIN_WINDOW"},
		"bad settle env":       {env: map[string]string{"AUTOSRE_GROUP_SETTLE": "soon"}, want: "AUTOSRE_GROUP_SETTLE"},
		"bad rules env":        {env: map[string]string{"AUTOSRE_GROUP_RULES": "[1]"}, want: "AUTOSRE_GROUP_RULES"},
		"unknown rules env":    {env: map[string]string{"AUTOSRE_GROUP_RULES": `{"X":{"group_by":["a"]}}`}, want: "AUTOSRE_GROUP_RULES"},
		"invalid rules env":    {env: map[string]string{"AUTOSRE_GROUP_RULES": `{"X":{}}`}, want: "group_rules[X]"},
		"padded alertname":     {file: "group_rules:\n  \" HostDown\":\n    disabled: true\n", want: "group_rules keys"},
		"padded alertname env": {env: map[string]string{"AUTOSRE_GROUP_RULES": `{"HostDown ":{"disabled":true}}`}, want: "group_rules keys"},
		"settle past join":     {file: "group_join_window: 1m\ngroup_settle: 1h\n", want: "group_settle must be less than group_join_window"},
		"settle equals join":   {file: "group_join_window: 1m\ngroup_settle: 1m\n", want: "group_settle must be less than group_join_window"},
		"trailing rules env":   {env: map[string]string{"AUTOSRE_GROUP_RULES": `{"A":{"disabled":true}} junk`}, want: "AUTOSRE_GROUP_RULES"},
		"second object env":    {env: map[string]string{"AUTOSRE_GROUP_RULES": `{"A":{"disabled":true}}{}`}, want: "AUTOSRE_GROUP_RULES"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			path := ""
			if c.file != "" {
				path = writeFile(t, c.file)
			}
			_, err := Load(path, env(c.env))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to mention %q", err, c.want)
			}
		})
	}
}

func TestAgentKubeAndContext(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil || cfg.AgentKubeVaultPath != "" || cfg.AgentKubeNamespace != "" || cfg.AgentKubeServer != "https://kubernetes.default.svc" || cfg.AgentContext != "" ||
		!cfg.AgentKubeClusterWide {
		t.Fatalf("defaults: %+v %v", cfg, err)
	}
	spec, err := cfg.AgentSpec("autosre")
	if err != nil || spec.KubeVaultPath != "" || spec.Context != "" {
		t.Fatalf("off spec: %+v %v", spec, err)
	}

	cfg, err = Load(writeFile(t, agentYAML+"agent_kube_vault_path: kubernetes/creds/readonly\nagent_context: |\n  Site: lab.\n"), agentEnv(nil))
	if err != nil {
		t.Fatal(err)
	}
	spec, err = cfg.AgentSpec("autosre")
	if err != nil || spec.KubeVaultPath != "kubernetes/creds/readonly" || spec.KubeNamespace != "autosre" || spec.KubeServer != "https://kubernetes.default.svc" ||
		spec.Context != "Site: lab.\n" || !spec.KubeClusterWide {
		t.Fatalf("file spec: %+v %v", spec, err)
	}

	cfg, err = Load("", env(map[string]string{
		"AUTOSRE_AGENT_KUBE_VAULT_PATH":   " kube/creds/ro ",
		"AUTOSRE_AGENT_KUBE_NAMESPACE":    "other",
		"AUTOSRE_AGENT_KUBE_SERVER":       "https://k8s.example.org:6443",
		"AUTOSRE_AGENT_CONTEXT":           "Line one.\nLine two.",
		"AUTOSRE_AGENT_KUBE_CLUSTER_WIDE": " false ",
	}))
	if err != nil || cfg.AgentKubeVaultPath != "kube/creds/ro" || cfg.AgentKubeNamespace != "other" || cfg.AgentKubeServer != "https://k8s.example.org:6443" ||
		cfg.AgentContext != "Line one.\nLine two." || cfg.AgentKubeClusterWide {
		t.Fatalf("env: %+v %v", cfg, err)
	}
	if spec, err = cfg.AgentSpec("autosre"); err != nil || spec.KubeNamespace != "other" || spec.KubeClusterWide {
		t.Fatalf("namespace override: %+v %v", spec, err)
	}

	for name, tc := range map[string]struct{ env map[string]string }{
		"bad path":         {map[string]string{"AUTOSRE_AGENT_KUBE_VAULT_PATH": "kube creds"}},
		"dotdot path":      {map[string]string{"AUTOSRE_AGENT_KUBE_VAULT_PATH": "kube/../sys"}},
		"bad namespace":    {map[string]string{"AUTOSRE_AGENT_KUBE_VAULT_PATH": "k/creds/r", "AUTOSRE_AGENT_KUBE_NAMESPACE": "Not_A_NS"}},
		"http server":      {map[string]string{"AUTOSRE_AGENT_KUBE_VAULT_PATH": "k/creds/r", "AUTOSRE_AGENT_KUBE_SERVER": "http://k8s.example.org"}},
		"long context":     {map[string]string{"AUTOSRE_AGENT_CONTEXT": strings.Repeat("a", 8<<10+1)}},
		"binary context":   {map[string]string{"AUTOSRE_AGENT_CONTEXT": "a\xffb"}},
		"nul context":      {map[string]string{"AUTOSRE_AGENT_CONTEXT": "a\x00b"}},
		"bad cluster-wide": {map[string]string{"AUTOSRE_AGENT_KUBE_CLUSTER_WIDE": "sometimes"}},
	} {
		if _, err := Load("", env(tc.env)); err == nil || !strings.Contains(err.Error(), "agent_") {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	if _, err := Load("", env(map[string]string{"AUTOSRE_AGENT_CONTEXT": strings.Repeat("a", 8<<10)})); err != nil {
		t.Errorf("8 KiB context refused: %v", err)
	}
	if cfg, err := Load(writeFile(t, agentYAML+"agent_kube_cluster_wide: false\n"), agentEnv(nil)); err != nil || cfg.AgentKubeClusterWide {
		t.Errorf("agent_kube_cluster_wide: false in the file: %v %v", cfg.AgentKubeClusterWide, err)
	}
	if _, err := Load("", env(map[string]string{"AUTOSRE_AGENT_KUBE_SERVER": "http://ignored"})); err != nil {
		t.Errorf("the server is only checked when kube access is on: %v", err)
	}
}
