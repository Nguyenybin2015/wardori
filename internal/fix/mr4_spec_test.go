package fix

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func TestV18_GoModSafety(t *testing.T) {
	for _, tc := range []struct {
		name        string
		goMod       string
		up          Upgrade
		wantContain string
	}{
		{
			name:  "already newer",
			goMod: "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.20.0\n",
			up:    Upgrade{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.5", To: "v0.3.8", File: "go.mod"},
		},
		{
			name:  "already at target",
			goMod: "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.8\n",
			up:    Upgrade{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.5", To: "v0.3.8", File: "go.mod"},
		},
		{
			name:  "unknown module",
			goMod: "module example.com/app\n\ngo 1.22\n",
			up:    Upgrade{Ecosystem: "go", Name: "golang.org/x/net", From: "v0.1.0", To: "v0.38.0", File: "go.mod"},
		},
		{
			name:        "target-side replace with require",
			goMod:       "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.5\n\nreplace example.com/old => golang.org/x/text v0.3.5\n",
			up:          Upgrade{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.5", To: "v0.3.8", File: "go.mod"},
			wantContain: "replace",
		},
		{
			name:        "target-side replace without require",
			goMod:       "module example.com/app\n\ngo 1.22\n\nreplace example.com/old => golang.org/x/text v0.3.5\n",
			up:          Upgrade{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.5", To: "v0.3.8", File: "go.mod"},
			wantContain: "replace",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bin := t.TempDir()
			sentinel := filepath.Join(t.TempDir(), "called.log")
			script := "#!/bin/sh\necho \"$@\" >> '" + sentinel + "'\nexit 1\n"
			if err := os.WriteFile(filepath.Join(bin, "go"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

			dir := t.TempDir()
			write(t, dir, map[string]string{"go.mod": tc.goMod})

			changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{tc.up}})
			if err == nil {
				t.Fatalf("expected error, got nil (changed=%v)", changed)
			}
			if len(changed) != 0 {
				t.Errorf("expected no changed files, got %v", changed)
			}
			if tc.wantContain != "" && !strings.Contains(err.Error(), tc.wantContain) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), tc.wantContain)
			}
			if got := read(t, dir, "go.mod"); got != tc.goMod {
				t.Errorf("go.mod changed:\ngot:\n%s\nwant:\n%s", got, tc.goMod)
			}
			if data, statErr := os.ReadFile(sentinel); statErr == nil {
				t.Errorf("fake go must not be invoked, got calls: %q", string(data))
			}
		})
	}
}

func TestV19_NPMEditDirectRangeMatching(t *testing.T) {
	t.Run("negative cases leave manifest untouched", func(t *testing.T) {
		for _, tc := range []struct {
			rng, from, to string
		}{
			{"^0.21.0", "0.27.0", "0.27.2"},
			{"^0.0.3", "0.0.8", "0.0.9"},
			{"1.2.0", "1.5.0", "1.5.2"},
			{"=1.2.0", "1.5.0", "1.5.2"},
			{"v1.2.0", "1.5.0", "1.5.2"},
			{"~1.2.0", "1.5.0", "1.5.2"},
			{"1.2", "1.5.0", "1.5.2"},
			{"1.2.x", "1.5.0", "1.5.2"},
			{"^1.2", "1.1.0", "1.1.5"},
			{"^0.2", "0.5.0", "0.5.2"},
		} {
			t.Run(tc.rng+"_"+tc.from+"->"+tc.to, func(t *testing.T) {
				in := `{"dependencies":{"a":"` + tc.rng + `"}}`
				p := &npmProject{files: map[string][]byte{npmManifest: []byte(in)}}
				edited, err := p.editDirect(Upgrade{Name: "a", From: tc.from, To: tc.to, Direct: false})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if edited {
					t.Errorf("expected edited=false for range %q and %s -> %s, got %s", tc.rng, tc.from, tc.to, string(p.files[npmManifest]))
				}
				if got := string(p.files[npmManifest]); got != in {
					t.Errorf("manifest changed: got %s, want %s", got, in)
				}
			})
		}
	})

	t.Run("positive cases preserve range style", func(t *testing.T) {
		for _, tc := range []struct {
			rng, from, to, want string
		}{
			{"^0.21.0", "0.21.1", "0.21.4", "^0.21.4"},
			{"~1.2.0", "1.2.3", "1.2.5", "~1.2.5"},
			{"1.2.0", "1.2.0", "1.2.5", "1.2.5"},
		} {
			t.Run(tc.rng+"_"+tc.from+"->"+tc.to, func(t *testing.T) {
				in := `{"dependencies":{"a":"` + tc.rng + `"}}`
				want := `{"dependencies":{"a":"` + tc.want + `"}}`
				p := &npmProject{files: map[string][]byte{npmManifest: []byte(in)}}
				edited, err := p.editDirect(Upgrade{Name: "a", From: tc.from, To: tc.to, Direct: true})
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !edited {
					t.Fatalf("expected edited=true for range %q and %s -> %s", tc.rng, tc.from, tc.to)
				}
				if got := string(p.files[npmManifest]); got != want {
					t.Errorf("got %s, want %s", got, want)
				}
			})
		}
	})
}

func TestV19_NPMAddOverrideExactBase(t *testing.T) {
	t.Run("does not suffix-match ^11.2.3 with 1.2.3", func(t *testing.T) {
		in := `{"dependencies":{"foo":"^11.2.3"}}`
		p := &npmProject{files: map[string][]byte{npmManifest: []byte(in)}}
		if err := p.addOverride(Upgrade{Name: "foo", From: "1.2.0", To: "1.2.3"}, false); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got, ok, err := nestedString(p.files[npmManifest], "overrides", "foo@1.2.0 || 1.2.3")
		if err != nil || !ok {
			t.Fatalf("override missing: ok=%v err=%v manifest=%s", ok, err, string(p.files[npmManifest]))
		}
		if got != "1.2.3" {
			t.Errorf("override value = %q, want %q (must not be $foo)", got, "1.2.3")
		}
	})

	t.Run("uses $foo when direct dependency matches exact target", func(t *testing.T) {
		in := `{"dependencies":{"foo":"1.2.3"}}`
		p := &npmProject{files: map[string][]byte{npmManifest: []byte(in)}}
		if err := p.addOverride(Upgrade{Name: "foo", From: "1.2.0", To: "1.2.3"}, true); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		got, ok, err := nestedString(p.files[npmManifest], "overrides", "foo")
		if err != nil || !ok {
			t.Fatalf("override missing: ok=%v err=%v manifest=%s", ok, err, string(p.files[npmManifest]))
		}
		if got != "$foo" {
			t.Errorf("override value = %q, want %q", got, "$foo")
		}
	})
}

func TestV19_ParseObjectTruncatedNoPanic(t *testing.T) {
	for _, in := range []string{
		`{"dependencies"`,
		`{"dependencies"   `,
		`{"dependencies" x}`,
		`{"a":`,
		`{"a":1,"b"`,
	} {
		t.Run(in, func(t *testing.T) {
			var (
				err      error
				panicked any
			)
			func() {
				defer func() { panicked = recover() }()
				_, err = parseObject([]byte(in), 0, len(in))
			}()
			if panicked != nil {
				t.Fatalf("parseObject(%q) panicked: %v", in, panicked)
			}
			if err == nil {
				t.Fatalf("parseObject(%q) returned nil error", in)
			}
		})
	}

	t.Run("applyNPM returns error without panic on truncated package.json", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, map[string]string{
			"package.json":      `{"dependencies"`,
			"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}}`,
		})
		var (
			err      error
			panicked any
		)
		func() {
			defer func() { panicked = recover() }()
			_, err = applyNPM(context.Background(), dir, "package-lock.json", []Upgrade{
				{Ecosystem: "npm", Name: "a", From: "1.0.0", To: "1.0.1", File: "package-lock.json"},
			})
		}()
		if panicked != nil {
			t.Fatalf("applyNPM panicked: %v", panicked)
		}
		if err == nil {
			t.Fatal("applyNPM returned nil error on truncated package.json")
		}
	})
}

func TestF23_WriteFilesAtomicAndPreserveMode(t *testing.T) {
	t.Run("preserves file modes and leaves no temp files", func(t *testing.T) {
		dir := t.TempDir()
		aPath := filepath.Join(dir, "a.txt")
		bPath := filepath.Join(dir, "b.txt")
		if err := os.WriteFile(aPath, []byte("old-a"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bPath, []byte("old-b"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(aPath, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(bPath, 0o640); err != nil {
			t.Fatal(err)
		}

		before := map[string][]byte{"a.txt": []byte("old-a"), "b.txt": []byte("old-b")}
		after := map[string][]byte{"a.txt": []byte("new-a"), "b.txt": []byte("new-b")}
		if _, err := writeFiles(dir, before, after); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		for name, want := range map[string]struct {
			content string
			mode    os.FileMode
		}{
			"a.txt": {"new-a", 0o600},
			"b.txt": {"new-b", 0o640},
		} {
			if got := read(t, dir, name); got != want.content {
				t.Errorf("%s content = %q, want %q", name, got, want.content)
			}
			info, err := os.Stat(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != want.mode {
				t.Errorf("%s mode = %04o, want %04o", name, got, want.mode)
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".wardori-tmp-") {
				t.Errorf("leftover temp file: %s", e.Name())
			}
		}
	})

	t.Run("rollback restores content and mode when later write fails", func(t *testing.T) {
		for range 20 {
			dir := t.TempDir()
			outside := t.TempDir()
			outFile := filepath.Join(outside, "target.txt")
			if err := os.WriteFile(outFile, []byte("keep"), 0o644); err != nil {
				t.Fatal(err)
			}
			aPath := filepath.Join(dir, "a.txt")
			if err := os.WriteFile(aPath, []byte("old-a"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(aPath, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outFile, filepath.Join(dir, "b.txt")); err != nil {
				t.Fatal(err)
			}

			before := map[string][]byte{"a.txt": []byte("old-a"), "b.txt": []byte("keep")}
			after := map[string][]byte{"a.txt": []byte("new-a"), "b.txt": []byte("evil")}
			if _, err := writeFiles(dir, before, after); err == nil {
				t.Fatal("expected error writing symlink target")
			}
			if got := read(t, dir, "a.txt"); got != "old-a" {
				t.Fatalf("a.txt content after rollback = %q, want %q", got, "old-a")
			}
			info, err := os.Stat(aPath)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o600 {
				t.Fatalf("a.txt mode after rollback = %04o, want 0600", got)
			}
			if got, err := os.ReadFile(outFile); err != nil || string(got) != "keep" {
				t.Fatalf("outside file modified: %q %v", string(got), err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				if strings.HasPrefix(e.Name(), ".wardori-tmp-") {
					t.Fatalf("leftover temp file: %s", e.Name())
				}
			}
		}
	})
}

func TestF23_NPMMultiVersionBatch(t *testing.T) {
	baseFiles := map[string]string{
		"package.json":      `{"dependencies":{"a":"1.0.0","b":"1.0.0"}}`,
		"package-lock.json": `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/foo":{"version":"1.0.0"},"node_modules/b":{"version":"1.0.0"},"node_modules/b/node_modules/foo":{"version":"2.0.0"}}}`,
	}
	ups := []Upgrade{
		{Ecosystem: "npm", Name: "foo", From: "1.0.0", To: "1.0.2", File: "package-lock.json"},
		{Ecosystem: "npm", Name: "foo", From: "2.0.0", To: "2.0.2", File: "package-lock.json"},
	}

	t.Run("both versions resolved in single batch succeeds without false failure", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, baseFiles)
		bin := t.TempDir()
		callsLog := filepath.Join(t.TempDir(), "calls.log")
		script := "#!/bin/sh\n" +
			"echo \"$*\" >> '" + callsLog + "'\n" +
			"a_ver=1.0.0\n" +
			"b_ver=2.0.0\n" +
			"grep -q 'foo@1.0.0 || 1.0.2' package.json && a_ver=1.0.2\n" +
			"grep -q 'foo@2.0.0 || 2.0.2' package.json && b_ver=2.0.2\n" +
			"cat > package-lock.json <<EOF\n" +
			"{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/a\":{\"version\":\"1.0.0\"},\"node_modules/a/node_modules/foo\":{\"version\":\"$a_ver\"},\"node_modules/b\":{\"version\":\"1.0.0\"},\"node_modules/b/node_modules/foo\":{\"version\":\"$b_ver\"}}}\n" +
			"EOF\n"
		if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

		if _, err := Apply(context.Background(), dir, Plan{Upgrades: ups}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		lock, err := parseLock([]byte(read(t, dir, "package-lock.json")))
		if err != nil {
			t.Fatal(err)
		}
		vers := lock.versions()["foo"]
		if !vers["1.0.2"] || !vers["2.0.2"] {
			t.Errorf("resolved foo versions = %v, want 1.0.2 and 2.0.2", vers)
		}
		data, err := os.ReadFile(callsLog)
		if err != nil {
			t.Fatal(err)
		}
		calls := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(calls) != 1 {
			t.Errorf("expected 1 npm batch invocation (no false failure for 2.0.2), got %d: %v", len(calls), calls)
		}
	})

	t.Run("partial batch failure reports 1.0.0->1.0.2 and keeps 2.0.2", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, baseFiles)
		bin := t.TempDir()
		script := "#!/bin/sh\n" +
			"b_ver=2.0.0\n" +
			"grep -q 'foo@2.0.0 || 2.0.2' package.json && b_ver=2.0.2\n" +
			"cat > package-lock.json <<EOF\n" +
			"{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/a\":{\"version\":\"1.0.0\"},\"node_modules/a/node_modules/foo\":{\"version\":\"1.0.0\"},\"node_modules/b\":{\"version\":\"1.0.0\"},\"node_modules/b/node_modules/foo\":{\"version\":\"$b_ver\"}}}\n" +
			"EOF\n"
		if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

		_, err := Apply(context.Background(), dir, Plan{Upgrades: ups})
		if err == nil {
			t.Fatal("expected error when foo 1.0.0 remains unresolved")
		}
		failed := Failed(err)
		if len(failed) != 1 || failed[0].Name != "foo" || failed[0].From != "1.0.0" || failed[0].To != "1.0.2" {
			t.Errorf("Failed(err) = %+v, want [foo 1.0.0 -> 1.0.2]", failed)
		}
		if !strings.Contains(err.Error(), "foo 1.0.0 -> 1.0.2") {
			t.Errorf("error = %q, want it to contain %q", err.Error(), "foo 1.0.0 -> 1.0.2")
		}
		lock, err := parseLock([]byte(read(t, dir, "package-lock.json")))
		if err != nil {
			t.Fatal(err)
		}
		if !lock.versions()["foo"]["2.0.2"] {
			t.Errorf("expected 2.0.2 in package-lock.json, got %v", lock.versions()["foo"])
		}
	})
}

func TestF23_BuildPlanGoV2WithinMajor(t *testing.T) {
	r := &model.Report{
		TargetType: "directory",
		Findings: []model.Finding{
			finding("CVE-1", "go", "github.com/a/b", "v1.0.0", "1.2.0, 2.0.0", "go.mod"),
			finding("CVE-2", "go", "github.com/a/b", "v1.0.0", "2.0.0", "go.mod"),
		},
	}

	got := BuildPlan(r, true)
	wantUpgrades := []Upgrade{{
		Ecosystem: "go",
		Name:      "github.com/a/b",
		From:      "v1.0.0",
		To:        "v1.2.0",
		File:      "go.mod",
		Direct:    true,
		Major:     false,
		Fixes:     []string{"CVE-1"},
	}}
	wantManual := []Upgrade{{
		Ecosystem: "go",
		Name:      "github.com/a/b",
		From:      "v1.2.0",
		To:        "v2.0.0",
		File:      "go.mod",
		Direct:    true,
		Major:     true,
		Fixes:     []string{"CVE-2"},
	}}
	if !reflect.DeepEqual(got.Upgrades, wantUpgrades) || !reflect.DeepEqual(got.Manual, wantManual) {
		t.Errorf("got  Upgrades=%+v Manual=%+v\nwant Upgrades=%+v Manual=%+v", got.Upgrades, got.Manual, wantUpgrades, wantManual)
	}
}
