package scanner

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestJobRelWindowsPaths(t *testing.T) {
	j := &job{
		opts: Options{
			Target:     `C:\Users\dev\MyProject`,
			TargetType: TargetDirectory,
		},
	}
	for _, tc := range []struct {
		in, want string
	}{
		{`C:\Users\dev\MyProject\src\app.go`, "src/app.go"},
		{`c:\Users\dev\MyProject\src\sub\file.js`, "src/sub/file.js"},
		{`C:/Users/dev/MyProject/pkg/main.go`, "pkg/main.go"},
		{`.\relative\mod.py`, "relative/mod.py"},
	} {
		if got := j.rel(tc.in); got != tc.want {
			t.Errorf("rel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestJobErrorTextRedactsWindowsPaths(t *testing.T) {
	j := &job{
		dir: `C:\Users\dev\AppData\Local\Temp\wardori-scan-123`,
		opts: Options{
			Target:     `D:\work\secret-repo`,
			TargetType: TargetDirectory,
		},
	}
	raw := `error reading D:\work\secret-repo\app.go and D:/work/secret-repo/lib.go using C:\Users\dev\AppData\Local\Temp\wardori-scan-123\out.json`
	got := j.errorText(raw)
	for _, leaked := range []string{`secret-repo`, `wardori-scan-123`, `D:\work`, `D:/work`} {
		if strings.Contains(got, leaked) {
			t.Errorf("errorText leaked %q in %q", leaked, got)
		}
	}
	if !strings.Contains(got, "<target>") || !strings.Contains(got, "<tmp>") {
		t.Errorf("errorText = %q, expected <target> and <tmp> placeholders", got)
	}
}

func TestGitleaksConfigMatchesWindowsSeparators(t *testing.T) {
	compile := func(cfg string) []*regexp.Regexp {
		t.Helper()
		idx := strings.Index(cfg, "paths = ")
		if idx < 0 {
			t.Fatalf("missing paths list in config:\n%s", cfg)
		}
		line := strings.TrimSpace(cfg[idx+len("paths = "):])
		var patterns []string
		if err := json.Unmarshal([]byte(line), &patterns); err != nil {
			t.Fatalf("unmarshal patterns %q: %v", line, err)
		}
		var res []*regexp.Regexp
		for _, pat := range patterns {
			re, err := regexp.Compile(pat)
			if err != nil {
				t.Fatalf("invalid regex %q: %v", pat, err)
			}
			res = append(res, re)
		}
		return res
	}
	matchAny := func(res []*regexp.Regexp, p string) bool {
		for _, re := range res {
			if re.MatchString(p) {
				return true
			}
		}
		return false
	}

	dirRes := compile(gitleaksConfig(`C:\Users\dev\repo/`, []string{"**/node_modules/"}, []string{"test/fixtures/**"}))
	for _, wantMatch := range []string{
		`C:\Users\dev\repo\test\fixtures\sample.txt`,
		`C:/Users/dev/repo/test/fixtures/sample.txt`,
		`C:\Users\dev\repo\node_modules\pkg\index.js`,
	} {
		if !matchAny(dirRes, wantMatch) {
			t.Errorf("expected %q to match directory allowlist", wantMatch)
		}
	}
	if matchAny(dirRes, `C:\Users\dev\repo\src\main.go`) {
		t.Errorf("unexpected match for src/main.go")
	}

	rootHistRes := compile(gitleaksConfig("", []string{"test/fixtures/**"}))
	if !matchAny(rootHistRes, "test/fixtures/sample.txt") {
		t.Errorf("expected empty prefix history allowlist to match test/fixtures/sample.txt")
	}
	subHistRes := compile(gitleaksConfig("sub/", []string{"test/fixtures/**"}))
	if !matchAny(subHistRes, "sub/test/fixtures/sample.txt") {
		t.Errorf("expected sub/ prefix history allowlist to match sub/test/fixtures/sample.txt")
	}
}

func TestEnvironWindowsVarsAndMerge(t *testing.T) {
	all := []string{
		"Path=C:\\Windows\\System32",
		"SYSTEMROOT=C:\\Windows",
		"WINDIR=C:\\Windows",
		"COMSPEC=C:\\Windows\\System32\\cmd.exe",
		"PATHEXT=.COM;.EXE;.BAT;.CMD",
		"USERPROFILE=C:\\Users\\dev",
		"LOCALAPPDATA=C:\\Users\\dev\\AppData\\Local",
		"APPDATA=C:\\Users\\dev\\AppData\\Roaming",
		"TEMP=C:\\old-temp",
		"TMP=C:\\old-tmp",
		"HOMEDRIVE=C:",
		"HOMEPATH=\\Users\\dev",
		"SYSTEMDRIVE=C:",
		"PROGRAMDATA=C:\\ProgramData",
		"GITHUB_TOKEN=should-be-dropped",
		"WARDORI_DATABASE_URL=postgres://secret",
	}
	got := environ(all, false)
	for _, want := range []string{"SYSTEMROOT=C:\\Windows", "WINDIR=C:\\Windows", "COMSPEC=C:\\Windows\\System32\\cmd.exe", "PATHEXT=.COM;.EXE;.BAT;.CMD", "LOCALAPPDATA=C:\\Users\\dev\\AppData\\Local", "PROGRAMDATA=C:\\ProgramData"} {
		if !slices.Contains(got, want) {
			t.Errorf("environ dropped %q; got %v", want, got)
		}
	}
	for _, forbidden := range []string{"GITHUB_TOKEN=should-be-dropped", "WARDORI_DATABASE_URL=postgres://secret"} {
		if slices.Contains(got, forbidden) {
			t.Errorf("environ leaked secret %q", forbidden)
		}
	}
	merged := mergeEnv(got, []string{"TEMP=C:\\new-temp", "TMP=C:\\new-tmp", "TMPDIR=C:\\new-tmp"})
	tempCount := 0
	for _, kv := range merged {
		if strings.HasPrefix(strings.ToUpper(kv), "TEMP=") {
			tempCount++
			if kv != "TEMP=C:\\new-temp" {
				t.Errorf("unexpected TEMP entry %q", kv)
			}
		}
	}
	if tempCount != 1 {
		t.Errorf("expected exactly 1 TEMP entry after merge, got %d (%v)", tempCount, merged)
	}
}
