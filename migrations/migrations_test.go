package migrations

import (
	"io/fs"
	"os"
	"strings"
	"testing"

	"github.com/IUCLabs/golib/pg"
)

func readDir(t *testing.T) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read migrations dir: %v", err)
	}
	out := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		out[e.Name()] = string(b)
	}
	if len(out) == 0 {
		t.Fatal("no .sql files in migrations/")
	}
	return out
}

// A file on disk but outside the embed pattern would pass review yet never run.
func TestEmbeddedMatchesDirectory(t *testing.T) {
	onDisk := readDir(t)
	entries, err := fs.ReadDir(FS, ".")
	if err != nil {
		t.Fatalf("read embedded migrations: %v", err)
	}
	if len(entries) != len(onDisk) {
		t.Fatalf("embedded %d files, migrations/ has %d", len(entries), len(onDisk))
	}
	for name, want := range onDisk {
		got, err := FS.ReadFile(name)
		if err != nil {
			t.Errorf("migrations/%s is not embedded", name)
			continue
		}
		if string(got) != want {
			t.Errorf("%s: embedded body differs from disk", name)
		}
	}
}

// golib re-runs a file missing from schema_migrations, so every CREATE must be a no-op the second time.
func TestMigrationsAreIdempotent(t *testing.T) {
	for name, body := range readDir(t) {
		for _, line := range strings.Split(body, "\n") {
			upper := strings.ToUpper(strings.TrimSpace(line))
			if !strings.HasPrefix(upper, "CREATE ") {
				continue
			}
			if !strings.Contains(upper, "IF NOT EXISTS") && !strings.Contains(upper, "CREATE OR REPLACE") {
				t.Errorf("%s: %q is not guarded with IF NOT EXISTS", name, strings.TrimSpace(line))
			}
		}
	}
}

func TestMigrationNamesAreNumbered(t *testing.T) {
	for name := range readDir(t) {
		if len(name) < 5 || strings.Trim(name[:4], "0123456789") != "" || name[4] != '_' {
			t.Errorf("%s: want NNNN_description.sql so lexical order is version order", name)
		}
	}
}

// Renaming the lock during a rolling deploy would let two versions migrate at once.
func TestLockKeyIsStable(t *testing.T) {
	const deployedKey int64 = 2119780046624723852
	if got := pg.LockKey(LockName); got != deployedKey {
		t.Fatalf("LockKey(%q) = %d, want %d", LockName, got, deployedKey)
	}
}
