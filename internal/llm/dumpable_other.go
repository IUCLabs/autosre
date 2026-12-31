//go:build !linux

package llm

// HideSecrets is a no-op outside Linux.
func HideSecrets() error { return nil }
