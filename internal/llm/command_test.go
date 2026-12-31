package llm

import (
	"strings"
	"testing"
)

func TestValidateCommandAccepts(t *testing.T) {
	cases := map[string][]string{
		"default":              DefaultCommand,
		"print long":           {"claude", "--print", "--output-format", "json"},
		"eq output":            {"claude", "-p", "--output-format=json"},
		"order":                {"claude", "--output-format", "json", "--fallback-model", "haiku", "-p"},
		"ccproxy wrapper":      {"ccproxy", "key", "exec", "--", "claude", "-p", "--output-format", "json"},
		"absolute claude":      {"/usr/local/bin/claude", "-p", "--output-format", "json"},
		"wrapped absolute":     {"env", "-i", "/opt/bin/claude", "-p", "--output-format", "json"},
		"append prompt":        {"claude", "-p", "--output-format", "json", "--append-system-prompt", "be brief"},
		"append prompt eq":     {"claude", "-p", "--output-format", "json", "--append-system-prompt=a=b"},
		"empty append prompt":  {"claude", "-p", "--output-format", "json", "--append-system-prompt", ""},
		"append prompt dashed": {"claude", "-p", "--output-format", "json", "--append-system-prompt", "--tools"},
		"fallback model":       {"claude", "-p", "--output-format", "json", "--fallback-model", "sonnet"},
	}
	for name, argv := range cases {
		t.Run(name, func(t *testing.T) {
			if err := ValidateCommand(argv); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestValidateCommandRejects(t *testing.T) {
	base := []string{"claude", "-p", "--output-format", "json"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }
	cases := map[string]struct {
		argv []string
		want string
	}{
		"empty":                  {nil, "no claude"},
		"no claude":              {[]string{"ccproxy", "key", "exec", "--", "-p", "--output-format", "json"}, "no claude"},
		"claude suffix":          {[]string{"claude-code", "-p", "--output-format", "json"}, "no claude"},
		"empty wrapper arg":      {[]string{"", "claude", "-p", "--output-format", "json"}, "argument 0 is empty"},
		"nul":                    {[]string{"cc\x00", "claude", "-p", "--output-format", "json"}, "NUL"},
		"no print":               {[]string{"claude", "--output-format", "json"}, "-p or --print"},
		"no output format":       {[]string{"claude", "-p"}, "--output-format json"},
		"text output":            {[]string{"claude", "-p", "--output-format", "text"}, "must be json"},
		"stream output eq":       {[]string{"claude", "-p", "--output-format=stream-json"}, "must be json"},
		"print as prompt value":  {[]string{"claude", "--append-system-prompt", "-p", "--output-format", "json"}, "-p or --print"},
		"json as prompt value":   {[]string{"claude", "-p", "--append-system-prompt", "--output-format=json"}, "--output-format json"},
		"print before claude":    {[]string{"wrap", "-p", "claude", "--output-format", "json"}, "-p or --print"},
		"trailing append":        {with("--append-system-prompt"), "needs a value"},
		"trailing fallback":      {with("--fallback-model"), "needs a value"},
		"trailing output format": {[]string{"claude", "-p", "--output-format"}, "needs a value"},
		"empty fallback":         {with("--fallback-model", ""), "needs a model"},
		"value on bool":          {[]string{"claude", "--print=true", "--output-format", "json"}, "takes no value"},
		"relative claude":        {[]string{"./claude", "-p", "--output-format", "json"}, "relative path"},
		"relative dir claude":    {[]string{"bin/claude", "-p", "--output-format", "json"}, "relative path"},
		"relative wrapper":       {[]string{"./ccproxy", "key", "exec", "--", "claude", "-p", "--output-format", "json"}, "relative path"},
		"wrapped relative":       {[]string{"env", "bin/claude", "-p", "--output-format", "json"}, "relative path"},
		"print eq":               {[]string{"claude", "-p=1", "--output-format", "json"}, "not an allowed"},
		"combined short":         {[]string{"claude", "-pc", "--output-format", "json"}, "not an allowed"},
		"double print":           {with("--print"), "more than once"},
		"double output":          {with("--output-format", "json"), "more than once"},
		"positional":             {with("hello"), "not an allowed"},
		"double dash":            {with("--", "x"), "not an allowed"},
		"single dash":            {with("-"), "not an allowed"},
		"empty after claude":     {with(""), "not an allowed"},
	}
	for _, f := range []string{
		"--chrome", "--ide", "--brief", "--agents", "--agent", "--file", "--permission-prompt-tool",
		"--resume", "-r", "--continue", "-c", "--session-id", "--fork-session", "--from-pr", "--teleport",
		"--bg", "--background", "--cloud", "--remote-control", "--worktree", "-w", "--input-format",
		"--tools", "--strict-mcp-config", "--setting-sources", "--permission-mode", "--no-session-persistence",
		"--model", "--max-turns", "--max-budget-usd", "--json-schema",
		"--settings", "--mcp-config", "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
		"--add-dir", "--plugin-dir", "--plugin-url", "--allowed-tools", "--allowedTools", "--disallowed-tools",
		"--disallowedTools", "--system-prompt", "--debug", "-d", "--append-system-prompt-file", "--verbose",
	} {
		cases["flag "+f] = struct {
			argv []string
			want string
		}{with(f, "x"), "not an allowed"}
		if strings.HasPrefix(f, "--") {
			cases["flag "+f+"="] = struct {
				argv []string
				want string
			}{with(f + "=x"), "not an allowed"}
		}
	}
	cases["system prompt before print"] = struct {
		argv []string
		want string
	}{[]string{"claude", "--system-prompt", "-p", "--output-format", "json"}, "--system-prompt"}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := ValidateCommand(tc.argv)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want mention of %q", err, tc.want)
			}
		})
	}
}

func TestValidateModel(t *testing.T) {
	for _, m := range []string{"", "sonnet", "claude-opus-5-5", "us.anthropic.claude-sonnet-5-5:0", "opus[1m]"} {
		if err := ValidateModel(m); err != nil {
			t.Errorf("%q: %v", m, err)
		}
	}
	for _, m := range []string{"-p", "--model", " sonnet", "a b", "x\n", strings.Repeat("a", 201)} {
		if err := ValidateModel(m); err == nil {
			t.Errorf("%q accepted", m)
		}
	}
}

func TestValidateTools(t *testing.T) {
	for _, ok := range []string{"", "default", "Bash,Read,Grep", "WebFetch", "Tool_2", strings.TrimSuffix(strings.Repeat("a,", 256), ",") + "b"} {
		if err := ValidateTools(ok); err != nil {
			t.Errorf("ValidateTools(%q) = %v", ok, err)
		}
	}
	for _, bad := range []string{"-x", "--dangerously-skip-permissions", "Bash\nRead", "Bash(rm *)", " default", "a\x00", strings.Repeat("a", 513),
		"Bash Read", "Bash,", ",Bash", "a,,, ", "Bash,,Read", "Bash, Read", "default ", "Bash,1x"} {
		if err := ValidateTools(bad); err == nil {
			t.Errorf("ValidateTools(%q) accepted", bad)
		}
	}
}
