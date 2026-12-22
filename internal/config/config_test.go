package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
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
	if cfg != Default() {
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
	if cfg != Default() {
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
	want := Config{ListenAddr: ":9100", LogFormat: "text", LogLevel: "WARN", ShutdownDelay: 0, ShutdownTimeout: 2 * time.Second}
	if cfg != want {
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
		"unknown key":       {file: "listen_adr: :1\n", want: "listen_adr"},
		"bad yaml":          {file: "listen_addr: [\n", want: "parse config"},
		"bad level":         {file: "log_level: loud\n", want: "log_level"},
		"bad format":        {file: "log_format: xml\n", want: "log_format"},
		"zero timeout":      {file: "shutdown_timeout: 0s\n", want: "shutdown_timeout"},
		"bare int timeout":  {file: "shutdown_timeout: 30\n", want: "parse config"},
		"ns timeout":        {file: "shutdown_timeout: 30ns\n", want: "shutdown_timeout"},
		"sub-second env":    {env: map[string]string{"AUTOSRE_SHUTDOWN_TIMEOUT": "500ms"}, want: "shutdown_timeout"},
		"bare int delay":    {file: "shutdown_delay: 5\n", want: "parse config"},
		"sub-second delay":  {file: "shutdown_delay: 500ms\n", want: "shutdown_delay"},
		"negative delay":    {file: "shutdown_delay: -1s\n", want: "shutdown_delay"},
		"bad env duration":  {env: map[string]string{"AUTOSRE_SHUTDOWN_TIMEOUT": "soon"}, want: "AUTOSRE_SHUTDOWN_TIMEOUT"},
		"bad env delay":     {env: map[string]string{"AUTOSRE_SHUTDOWN_DELAY": "soon"}, want: "AUTOSRE_SHUTDOWN_DELAY"},
		"empty listen addr": {file: "listen_addr: \"\"\n", want: "listen_addr"},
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
