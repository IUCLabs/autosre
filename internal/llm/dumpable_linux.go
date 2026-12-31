package llm

import "golang.org/x/sys/unix"

// HideSecrets makes this process non-dumpable, so a child running as the same user cannot read its /proc/<pid>/environ or memory.
// Dumpable is per address space, so one call covers every thread; children reset it on exec.
func HideSecrets() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
