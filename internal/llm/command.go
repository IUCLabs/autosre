package llm

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

// modelRE is a model alias or name; it starts with a letter or digit so a model can never be read as a flag.
var modelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@\[\]-]{0,199}$`)

// ValidateModel accepts an empty model (the command's default) or a model alias or name.
func ValidateModel(m string) error {
	if m != "" && !modelRE.MatchString(m) {
		return fmt.Errorf("model must be a model alias or name, got %q", m)
	}
	return nil
}

// toolsRE is a --tools value: "default" or built-in tool names separated by single commas. Each name starts with a letter, so
// the value can never be read as a flag.
var toolsRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(,[A-Za-z][A-Za-z0-9_]*)*$`)

// maxToolsBytes bounds a --tools value.
const maxToolsBytes = 512

// ValidateTools accepts an empty value (no tools) or a --tools value of at most 512 bytes.
func ValidateTools(t string) error {
	if t != "" && (len(t) > maxToolsBytes || !toolsRE.MatchString(t)) {
		return fmt.Errorf("tools must be empty, \"default\" or tool names separated by commas (at most %d bytes), got %q", maxToolsBytes, t)
	}
	return nil
}

// claudeFlags is the allowlist for arguments after `claude`; true means the flag takes a value.
var claudeFlags = map[string]bool{
	"-p":                     false,
	"--print":                false,
	"--output-format":        true,
	"--append-system-prompt": true,
	"--fallback-model":       true,
}

// ValidateCommand accepts an optional wrapper prefix (such as `ccproxy key exec --`) ending at the first argument
// named claude, followed only by allowlisted claude flags, each at most once, including exactly one of -p/--print and
// --output-format json. Every argument is consumed, so the flags the runner appends cannot be swallowed as a value.
func ValidateCommand(argv []string) error {
	start := -1
	for i, a := range argv {
		if a == "" {
			return fmt.Errorf("argument %d is empty; an empty argument is only allowed as the --append-system-prompt value", i)
		}
		if strings.ContainsRune(a, 0) {
			return fmt.Errorf("argument %d holds a NUL byte", i)
		}
		isClaude := filepath.Base(a) == "claude"
		if (i == 0 || isClaude) && strings.ContainsRune(a, filepath.Separator) && !filepath.IsAbs(a) {
			return fmt.Errorf("argument %d: %q is a relative path; the command runs in an empty directory, so use a bare name or an absolute path", i, a)
		}
		if isClaude {
			start = i
			break
		}
	}
	if start < 0 {
		return errors.New("no claude argument; the command must run claude, optionally behind a wrapper prefix")
	}
	seen := map[string]bool{}
	for i := start + 1; i < len(argv); i++ {
		a := argv[i]
		name, value, hasValue := strings.Cut(a, "=")
		if !strings.HasPrefix(name, "--") {
			name, hasValue = a, false
		}
		takesValue, ok := claudeFlags[name]
		if !ok {
			return fmt.Errorf("argument %d: %q is not an allowed claude flag (allowed: -p, --print, --output-format json, --append-system-prompt, --fallback-model)", i, a)
		}
		if hasValue && !takesValue {
			return fmt.Errorf("argument %d: %s takes no value", i, name)
		}
		if takesValue && !hasValue {
			if i+1 >= len(argv) {
				return fmt.Errorf("argument %d: %s needs a value", i, name)
			}
			i++
			value = argv[i]
		}
		key := name
		if name == "--print" {
			key = "-p"
		}
		if seen[key] {
			return fmt.Errorf("argument %d: %s is set more than once", i, name)
		}
		seen[key] = true
		if strings.ContainsRune(value, 0) {
			return fmt.Errorf("argument %d: %s value holds a NUL byte", i, name)
		}
		switch name {
		case "--output-format":
			if value != "json" {
				return fmt.Errorf("argument %d: --output-format must be json", i)
			}
		case "--fallback-model":
			if value == "" {
				return fmt.Errorf("argument %d: --fallback-model needs a model", i)
			}
		}
	}
	if !seen["-p"] {
		return errors.New("must pass -p or --print")
	}
	if !seen["--output-format"] {
		return errors.New("must pass --output-format json")
	}
	return nil
}
