package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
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
		"unknown key":         {file: "listen_adr: :1\n", want: "listen_adr"},
		"bad yaml":            {file: "listen_addr: [\n", want: "parse config"},
		"bad level":           {file: "log_level: loud\n", want: "log_level"},
		"bad format":          {file: "log_format: xml\n", want: "log_format"},
		"zero timeout":        {file: "shutdown_timeout: 0s\n", want: "shutdown_timeout"},
		"bare int timeout":    {file: "shutdown_timeout: 30\n", want: "parse config"},
		"ns timeout":          {file: "shutdown_timeout: 30ns\n", want: "shutdown_timeout"},
		"sub-second env":      {env: map[string]string{"AUTOSRE_SHUTDOWN_TIMEOUT": "500ms"}, want: "shutdown_timeout"},
		"bare int delay":      {file: "shutdown_delay: 5\n", want: "parse config"},
		"sub-second delay":    {file: "shutdown_delay: 500ms\n", want: "shutdown_delay"},
		"negative delay":      {file: "shutdown_delay: -1s\n", want: "shutdown_delay"},
		"bad env duration":    {env: map[string]string{"AUTOSRE_SHUTDOWN_TIMEOUT": "soon"}, want: "AUTOSRE_SHUTDOWN_TIMEOUT"},
		"bad env delay":       {env: map[string]string{"AUTOSRE_SHUTDOWN_DELAY": "soon"}, want: "AUTOSRE_SHUTDOWN_DELAY"},
		"empty listen addr":   {file: "listen_addr: \"\"\n", want: "listen_addr"},
		"short token":         {env: map[string]string{"AUTOSRE_WEBHOOK_TOKEN": "short"}, want: "AUTOSRE_WEBHOOK_TOKEN"},
		"token in yaml":       {file: "webhook_token: abcdefghijklmnopqrstuvwxyz\n", want: "webhook_token"},
		"tiny body limit":     {file: "webhook_max_body_bytes: 10\n", want: "webhook_max_body_bytes"},
		"bad body env":        {env: map[string]string{"AUTOSRE_WEBHOOK_MAX_BODY_BYTES": "4MiB"}, want: "AUTOSRE_WEBHOOK_MAX_BODY_BYTES"},
		"url no scheme":       {file: "alertmanager_urls: [am:9093]\n", want: "alertmanager_urls[0]"},
		"url with creds":      {env: map[string]string{"AUTOSRE_ALERTMANAGER_URLS": "http://a:9093,http://u:p@b:9093"}, want: "alertmanager_urls[1]"},
		"url with query":      {file: "alertmanager_urls: [\"http://am:9093/?x=1\"]\n", want: "alertmanager_urls[0]"},
		"sub-second poll":     {file: "poll_interval: 500ms\n", want: "poll_interval"},
		"timeout > poll":      {file: "poll_interval: 5s\npoll_timeout: 10s\n", want: "poll_timeout"},
		"bad poll env":        {env: map[string]string{"AUTOSRE_POLL_TIMEOUT": "soon"}, want: "AUTOSRE_POLL_TIMEOUT"},
		"bad receiver":        {file: "poll_receiver: \"(\"\n", want: "poll_receiver"},
		"sub-second cooldown": {file: "incident_cooldown: 500ms\n", want: "incident_cooldown"},
		"negative cooldown":   {file: "incident_cooldown: -1m\n", want: "incident_cooldown"},
		"huge cooldown":       {env: map[string]string{"AUTOSRE_INCIDENT_COOLDOWN": "300h"}, want: "incident_cooldown"},
		"bad cooldown env":    {env: map[string]string{"AUTOSRE_INCIDENT_COOLDOWN": "soon"}, want: "AUTOSRE_INCIDENT_COOLDOWN"},
		"sub-second interval": {file: "incident_interval: 100ms\n", want: "incident_interval"},
		"bare int interval":   {file: "incident_interval: 10\n", want: "parse config"},
		"padded short token":  {env: map[string]string{"AUTOSRE_WEBHOOK_TOKEN": "  short-token  \n"}, want: "AUTOSRE_WEBHOOK_TOKEN"},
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
	cfg, err := Load(writeFile(t, "incident_cooldown: 1h\nincident_interval: 30s\n"), env(map[string]string{"AUTOSRE_INCIDENT_INTERVAL": "5s"}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IncidentCooldown != time.Hour || cfg.IncidentInterval != 5*time.Second {
		t.Fatalf("incident durations = %s/%s", cfg.IncidentCooldown, cfg.IncidentInterval)
	}
	cfg, err = Load(writeFile(t, "incident_cooldown: 0s\n"), env(nil))
	if err != nil || cfg.IncidentCooldown != 0 {
		t.Fatalf("zero cooldown must be allowed to disable reopening: %v %s", err, cfg.IncidentCooldown)
	}
	if _, err := Load(writeFile(t, "incident_cooldown: 168h\n"), env(nil)); err != nil {
		t.Fatalf("cooldown at the ceiling rejected: %v", err)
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
