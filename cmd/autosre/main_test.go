package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/IUCLabs/autosre/internal/config"
	"github.com/IUCLabs/autosre/internal/pgfake"
)

func runArgs(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestRunNoArgsPrintsUsage(t *testing.T) {
	code, _, stderr := runArgs(t)
	if code != 2 || !strings.Contains(stderr, "usage:") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestRunUnknownCommand(t *testing.T) {
	code, _, stderr := runArgs(t, "frobnicate")
	if code != 2 || !strings.Contains(stderr, `unknown command "frobnicate"`) {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestRunVersion(t *testing.T) {
	code, stdout, _ := runArgs(t, "version")
	if code != 0 || strings.TrimSpace(stdout) != version {
		t.Fatalf("code=%d stdout=%q", code, stdout)
	}
}

func TestServeHelpExitsZero(t *testing.T) {
	code, _, stderr := runArgs(t, "serve", "-h")
	if code != 0 || !strings.Contains(stderr, "-config") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestServeFailsOnInvalidConfigBeforeTouchingDatabase(t *testing.T) {
	t.Setenv("AUTOSRE_CONFIG", "")
	t.Setenv("AUTOSRE_LOG_FORMAT", "xml")
	code, _, stderr := runArgs(t, "serve")
	if code != 1 || !strings.Contains(stderr, "log_format") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestServeRequiresDatabaseSettings(t *testing.T) {
	for _, k := range []string{"AUTOSRE_CONFIG", "AUTOSRE_DATABASE_URL", "DATABASE_URL", "AUTOSRE_DBUSER", "PGUSER", "AUTOSRE_DBNAME", "PGDATABASE"} {
		t.Setenv(k, "")
	}
	t.Setenv("AUTOSRE_LOG_LEVEL", "error")
	code, _, stderr := runArgs(t, "serve")
	if code != 1 || !strings.Contains(stderr, "database config") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

func TestNewIssueWriter(t *testing.T) {
	reg := prometheus.NewRegistry()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := config.Default()
	if w, err := newIssueWriter(cfg, &pgfake.DB{}, reg, log); w != nil || err != nil {
		t.Fatalf("disabled writer built: %v %v", w, err)
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cfg.GitHubAppID, cfg.GitHubInstallationID = "123", 9
	cfg.GitHubPrivateKey = string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
	if w, err := newIssueWriter(cfg, &pgfake.DB{}, reg, log); w == nil || err != nil {
		t.Fatalf("env key: %v", err)
	}
	cfg.GitHubPrivateKey = ""
	cfg.GitHubPrivateKeyFile = filepath.Join(t.TempDir(), "absent.pem")
	if _, err := newIssueWriter(cfg, &pgfake.DB{}, prometheus.NewRegistry(), log); err == nil {
		t.Fatal("missing key file accepted")
	}
	p := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(p, []byte("MIIsecretmaterial"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.GitHubPrivateKeyFile = p
	if _, err := newIssueWriter(cfg, &pgfake.DB{}, prometheus.NewRegistry(), log); err == nil || strings.Contains(err.Error(), "MIIsecret") {
		t.Fatalf("bad key: %v", err)
	}
}
