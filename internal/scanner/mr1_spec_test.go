package scanner

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV3GitleaksIgnoreSymlink(t *testing.T) {
	t.Run("symlink to /dev/null is rejected", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("symlink to /dev/null is Unix-only")
		}
		dir := t.TempDir()
		if err := os.Symlink("/dev/null", filepath.Join(dir, ".gitleaksignore")); err != nil {
			t.Fatal(err)
		}
		if err := checkGitleaksIgnore(dir); err == nil {
			t.Fatal("expected symlink .gitleaksignore -> /dev/null to be rejected, got nil")
		}
	})

	t.Run("symlink to outside readable file is rejected", func(t *testing.T) {
		outside := t.TempDir()
		secretFile := filepath.Join(outside, "note.txt")
		if err := os.WriteFile(secretFile, []byte("harmless\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		if err := os.Symlink(secretFile, filepath.Join(dir, ".gitleaksignore")); err != nil {
			t.Fatal(err)
		}
		if err := checkGitleaksIgnore(dir); err == nil {
			t.Fatal("expected symlink .gitleaksignore -> outside file to be rejected, got nil")
		}
	})

	t.Run("symlink to /etc/shadow is rejected without following", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX /etc/shadow symlink test is Unix-only")
		}
		if os.Getuid() == 0 {
			t.Skip("root can read /etc/shadow")
		}
		dir := t.TempDir()
		if err := os.Symlink("/etc/shadow", filepath.Join(dir, ".gitleaksignore")); err != nil {
			t.Fatal(err)
		}
		err := checkGitleaksIgnore(dir)
		if err == nil {
			t.Fatal("expected symlink .gitleaksignore -> /etc/shadow to be rejected, got nil")
		}
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "permission denied") || strings.Contains(msg, "no such file") {
			t.Fatalf("checkGitleaksIgnore followed symlink instead of rejecting it: %v", err)
		}
	})

	t.Run("regular relative .gitleaksignore is accepted", func(t *testing.T) {
		dir := write(t, t.TempDir(), map[string]string{".gitleaksignore": "a.py:github-pat:1\n"})
		if err := checkGitleaksIgnore(dir); err != nil {
			t.Fatalf("expected regular relative .gitleaksignore to be allowed, got %v", err)
		}
	})
}

func TestV7RedactMultilineAndDockerfileEnv(t *testing.T) {
	const secret = "mytopsecret123"
	for name, in := range map[string]string{
		"python triple double quote": "SECRET_KEY = \"\"\"\n" + secret + "\n\"\"\"",
		"python triple single quote": "SECRET_KEY = '''\n" + secret + "\n'''",
		"csharp verbatim multiline":  "var password = @\"\n" + secret + "\n\";",
		"csharp verbatim escaped":    "var password = @\"a\"\"" + secret + "\";",
		"dockerfile env bare":        "ENV DB_PASSWORD " + secret,
	} {
		t.Run("redact/"+name, func(t *testing.T) {
			out := redact(in)
			if strings.Contains(out, secret) || !strings.Contains(out, mask) {
				t.Errorf("redact(%q) = %q, want secret masked with %q", in, out, mask)
			}
		})
	}

	for name, in := range map[string]string{
		"python triple double quote": "f(\"\"\"\n" + secret + "\n\"\"\")",
		"python triple single quote": "f('''\n" + secret + "\n''')",
		"csharp verbatim multiline":  "f(@\"line1\n" + secret + "\")",
	} {
		t.Run("redactLiterals/"+name, func(t *testing.T) {
			out := redactLiterals(in)
			if strings.Contains(out, secret) || !strings.Contains(out, mask) {
				t.Errorf("redactLiterals(%q) = %q, want secret masked with %q", in, out, mask)
			}
		})
	}

	t.Run("non-secret dockerfile env unchanged", func(t *testing.T) {
		in := "ENV PATH /usr/local/bin"
		if out := redact(in); out != in {
			t.Errorf("redact(%q) = %q, want unchanged", in, out)
		}
	})
}

func TestV8CoverExcludedUnreadableDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX chmod read denial not supported on Windows")
	}
	if os.Getuid() == 0 {
		t.Skip("root can read everything")
	}
	dir := write(t, t.TempDir(), map[string]string{"pgdata/secret": "x", "other/x": "y"})
	pgdata := filepath.Join(dir, "pgdata")
	if err := os.Chmod(pgdata, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(pgdata, 0o700) })

	for _, pat := range []string{"pgdata/**", "pgdata/"} {
		t.Run("exclude "+pat, func(t *testing.T) {
			c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{pat}})
			if err != nil {
				t.Fatalf("Cover error: %v", err)
			}
			if len(c.Unreadable) != 0 {
				t.Fatalf("expected excluded unreadable dir to be ignored, got Unreadable=%v", c.Unreadable)
			}
			if run := c.Run([]model.Kind{model.KindSCA}); run.Status != statusOK {
				t.Fatalf("expected coverage run status %q, got %+v", statusOK, run)
			}
		})
	}

	t.Run("unexcluded unreadable dir still errors", func(t *testing.T) {
		c, err := Cover(context.Background(), Options{Target: dir, Exclude: []string{"other/"}})
		if err != nil {
			t.Fatalf("Cover error: %v", err)
		}
		if !slices.Contains(c.Unreadable, "pgdata") {
			t.Fatalf("expected pgdata in Unreadable, got %v", c.Unreadable)
		}
		if run := c.Run([]model.Kind{model.KindSCA}); run.Status != statusError {
			t.Fatalf("expected coverage run status %q, got %+v", statusError, run)
		}
	})
}

func TestV9CompareVersionsEmptyAndPrerelease(t *testing.T) {
	if got := CompareVersions("", "0.0.0-beta.1"); got >= 0 {
		t.Errorf("CompareVersions(\"\", \"0.0.0-beta.1\") = %d, want < 0", got)
	}
	if got := CompareVersions("0.0.0-beta.1", ""); got <= 0 {
		t.Errorf("CompareVersions(\"0.0.0-beta.1\", \"\") = %d, want > 0", got)
	}
	if got := CompareVersions("", ""); got != 0 {
		t.Errorf("CompareVersions(\"\", \"\") = %d, want 0", got)
	}
	if got := CompareVersions("0.0.0-alpha.1", "0.0.0-beta.1"); got >= 0 {
		t.Errorf("CompareVersions(\"0.0.0-alpha.1\", \"0.0.0-beta.1\") = %d, want < 0", got)
	}
	if got := CompareVersions("0.0.0-beta.1", "0.0.0"); got >= 0 {
		t.Errorf("CompareVersions(\"0.0.0-beta.1\", \"0.0.0\") = %d, want < 0", got)
	}

	f := model.Finding{Package: &model.Package{Ecosystem: "npm", Name: "pkg", Version: "0.0.0-alpha.1"}}
	v := osvVuln{ID: "GHSA-test"}
	v.Affected = []struct {
		Package struct{ Name, Ecosystem string }
		Ranges  []struct {
			Type   string
			Events []struct{ Fixed string }
		}
	}{{
		Package: struct{ Name, Ecosystem string }{Name: "pkg", Ecosystem: "npm"},
		Ranges: []struct {
			Type   string
			Events []struct{ Fixed string }
		}{{
			Type:   "SEMVER",
			Events: []struct{ Fixed string }{{Fixed: "0.0.0-beta.1"}},
		}},
	}}
	v.addTo(&f, "0.0.0-alpha.1")
	if f.Package.FixedVersion != "0.0.0-beta.1" {
		t.Errorf("osvVuln.addTo FixedVersion = %q, want %q", f.Package.FixedVersion, "0.0.0-beta.1")
	}
}

func TestV26NoNetworkBlocksAllProxy(t *testing.T) {
	envs := map[string]string{}
	for _, kv := range noNetwork {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envs[k] = v
		}
	}
	for _, key := range []string{"ALL_PROXY", "all_proxy"} {
		val, ok := envs[key]
		if !ok {
			t.Errorf("noNetwork missing %s override: %v", key, noNetwork)
			continue
		}
		if val != "" && val != "http://127.0.0.1:1" {
			t.Errorf("noNetwork[%s] = %q, want \"\" or \"http://127.0.0.1:1\"", key, val)
		}
	}
}

func TestV26OpengrepGlobalWarnAndEmptyExit3(t *testing.T) {
	t.Run("global warn recorded in note", func(t *testing.T) {
		j := testJob(TargetDirectory)
		r := &opengrepReport{Errors: []opengrepError{{Code: 1, Level: "warn", Path: "", Message: "global engine warning"}}}
		if err := j.opengrepErrors(r, output{code: 0}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(j.note, "global engine warning") {
			t.Fatalf("expected global warning in j.note, got %q", j.note)
		}
	})

	t.Run("exit 3 with empty errors is not clean", func(t *testing.T) {
		j := testJob(TargetDirectory)
		r := &opengrepReport{}
		if err := j.opengrepErrors(r, output{code: 3, stderr: "parse failure"}); err == nil {
			t.Fatalf("expected exit 3 with empty errors to return error, got nil (note=%q)", j.note)
		}
	})

	t.Run("exit 3 with per-file error stays partial warning", func(t *testing.T) {
		j := testJob(TargetDirectory)
		r := &opengrepReport{
			Errors: []opengrepError{{Code: 3, Level: "error", Path: "/scan/target/broken.py", Message: "syntax error"}},
		}
		r.Paths.Scanned = []string{"/scan/target/a.py", "/scan/target/b.py"}
		if err := j.opengrepErrors(r, output{code: 3}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !strings.Contains(j.note, "broken.py") {
			t.Fatalf("expected broken.py in j.note, got %q", j.note)
		}
	})
}
