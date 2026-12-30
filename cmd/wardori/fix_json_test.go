package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFixJSON(t *testing.T) {
	bin := t.TempDir()
	fake := "#!/bin/sh\nmkdir -p \"$3/bin\"\nprintf '#!/bin/sh\\n' > \"$3/bin/python\"\nchmod +x \"$3/bin/python\"\n"
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tc := range []struct {
		name         string
		args         []string
		status, step string
		code         int
		output       string
	}{
		{"plan", nil, "planned", "", 0, ""},
		{"apply", []string{"--apply"}, "applied", "", 0, ""},
		{"passes", []string{"--apply", "--verify-cmd", "true"}, "verified", "", 0, ""},
		{"fails", []string{"--apply", "--verify-cmd", "echo '--- FAIL: <x>'; exit 4"}, "not_applied", "verify", 4, "--- FAIL: <x>"},
		{"times out", []string{"--apply", "--verify-cmd", "sleep 30", "--verify-timeout", "300ms"}, "not_applied", "verify", 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "requirements.txt"), "demo-pkg==1.0.0\n")
			var stdout, stderr strings.Builder
			c := rootCmd()
			c.SetOut(&stdout)
			c.SetErr(&stderr)
			c.SetArgs(append([]string{"fix", dir, "--from", writeFixFixtureReport(t, t.TempDir()), "--format", "json"}, tc.args...))
			err := c.Execute()
			var got fixResult
			if jerr := json.Unmarshal([]byte(stdout.String()), &got); jerr != nil {
				t.Fatalf("%v in %q", jerr, stdout.String())
			}
			if got.Status != tc.status || len(got.Automatic) != 1 || (err != nil) != (tc.step != "") || (got.Failure != nil) != (tc.step != "") {
				t.Fatalf("%s, error %v", stdout.String(), err)
			}
			if f := got.Failure; f != nil {
				if f.Step != tc.step || f.Output != tc.output || f.TimedOut != (tc.code == 0) || (f.ExitCode == nil) != f.TimedOut || (f.ExitCode != nil && *f.ExitCode != tc.code) {
					t.Errorf("failure %s", stdout.String())
				}
			}
		})
	}
}
