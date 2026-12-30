package fix

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// verifyIn upgrades a in a project with more files, and tests it with cmd. OUT is the project itself.
func verifyIn(t *testing.T, cmd string, timeout time.Duration, prepare func(dir string)) (dir string, err error) {
	t.Helper()
	fakePython(t)
	dir = t.TempDir()
	write(t, dir, map[string]string{"requirements.txt": "a==1.0\n", "app.py": "x = 1\n", "old.py": "", ".gitignore": "*.log\n", "run.log": "1\n"})
	if prepare != nil {
		prepare(dir)
	}
	plan := Plan{Upgrades: []Upgrade{{Ecosystem: "pypi", Name: "a", From: "1.0", To: "1.1", File: "requirements.txt"}}}
	_, err = ApplyVerifiedWithin(t.Context(), dir, plan, strings.ReplaceAll(cmd, "OUT", "'"+dir+"'"), timeout)
	return dir, err
}

func TestVerifyFailureShowsBothStreams(t *testing.T) {
	_, err := verifyIn(t, `echo "go: downloading x" >&2; echo "--- FAIL: TestLogin"; exit 3`, time.Minute, nil)
	var ve *VerifyError
	if !errors.As(err, &ve) || !strings.Contains(ve.Output, "--- FAIL: TestLogin") || !strings.Contains(ve.Output, "downloading") {
		t.Fatalf("error %v, want both streams", err)
	}
	if ve.Step != StepVerify || ve.ExitCode() != 3 || ve.TimedOut() {
		t.Errorf("step %q, exit code %d, timed out %t", ve.Step, ve.ExitCode(), ve.TimedOut())
	}
}

func TestVerifyFailureKeepsTheEndOfLongOutput(t *testing.T) {
	_, err := verifyIn(t, `i=0; while [ $i -lt 5000 ]; do echo "é noise $i"; i=$((i+1)); done; echo THE END; exit 1`, time.Minute, nil)
	var ve *VerifyError
	if !errors.As(err, &ve) || !strings.HasSuffix(ve.Output, "THE END") || len(ve.Output) > 2100 || !utf8.ValidString(ve.Output) {
		t.Fatalf("output %q", ve.Output)
	}
}

func TestVerifyTimeout(t *testing.T) {
	start := time.Now()
	_, err := verifyIn(t, `echo started; sleep 30`, 500*time.Millisecond, nil)
	var ve *VerifyError
	if !errors.As(err, &ve) || !ve.TimedOut() || !strings.Contains(err.Error(), "500ms") || !strings.Contains(ve.Output, "started") {
		t.Fatalf("error %v", err)
	}
	if time.Since(start) > 20*time.Second {
		t.Error("the command was not stopped")
	}
}

func TestVerifiedResultIsForTheCodeThatWasTested(t *testing.T) {
	git := func(dir string) {
		if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
	}
	for _, tc := range []struct {
		name, cmd, changed string
		prepare            func(string)
	}{
		{"edited", "echo 'x = 22' > OUT/app.py", "app.py", nil},
		{"added", "echo 1 > OUT/new.py", "new.py", nil},
		{"removed", "rm OUT/old.py", "old.py", nil},
		{"nothing", "true", "", nil},
		{"ignored by git", "echo 222 > OUT/run.log; echo 1 > OUT/b.log", "", git},
		{"git itself", "echo 222 > OUT/.git/index", "", git},
		{"in an ignored directory", "echo 'x = 22' > OUT/app.py", "app.py", func(dir string) {
			git(filepath.Dir(dir))
			write(t, filepath.Dir(dir), map[string]string{".gitignore": "*\n"})
		}},
		{"edited in git", "echo 'x = 22' > OUT/app.py", "app.py", git},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := verifyIn(t, tc.cmd, time.Minute, tc.prepare)
			got := read(t, dir, "requirements.txt")
			if tc.changed == "" {
				if err != nil || got != "a==1.1\n" {
					t.Fatalf("error %v, requirements.txt %q; want the upgrade", err, got)
				}
				return
			}
			var stale *StaleError
			if !errors.As(err, &stale) || !strings.Contains(err.Error(), tc.changed) || got != "a==1.0\n" {
				t.Fatalf("error %v, requirements.txt %q; want a refusal that names %s", err, got, tc.changed)
			}
		})
	}
}

func TestInstallFailureShowsBothStreams(t *testing.T) {
	_, err := verifyIn(t, "true", time.Minute, func(string) {
		bin := t.TempDir()
		script := "#!/bin/sh\necho 'a warning' >&2\necho 'the reason'\nexit 5\n"
		if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	})
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Step != StepInstall || ve.ExitCode() != 5 || !strings.HasPrefix(ve.Command, "python3 ") {
		t.Fatalf("%+v", err)
	}
	if !strings.Contains(ve.Output, "a warning") || !strings.Contains(ve.Output, "the reason") || strings.Count(err.Error(), "the reason") != 1 {
		t.Errorf("output %q, error %q", ve.Output, err)
	}
}

func TestOutputTailStartsWithALine(t *testing.T) {
	for in, want := range map[string]string{
		"short\nend":      "short\nend",
		"first line\nend": "end",
		"only one line":   "one line",
	} {
		o := &outputTail{limit: 9}
		for _, c := range []byte(in) {
			_, _ = o.Write([]byte{c})
		}
		if got := o.String(); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
