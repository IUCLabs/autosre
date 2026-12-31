package llm

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestHideSecretsClearsDumpable(t *testing.T) {
	if err := HideSecrets(); err != nil {
		t.Fatal(err)
	}
	got, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Fatalf("PR_GET_DUMPABLE = %d, want 0", got)
	}
}
