package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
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
