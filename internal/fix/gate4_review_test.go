package fix

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

// A gate run that could not apply every upgrade publishes none of them.
func TestGate4Review_PartialApplyIsUnverified(t *testing.T) {
	dir, plan := writeGateFixture(t)
	plan.Upgrades = append(plan.Upgrades, Upgrade{Ecosystem: "pypi", Name: "flask", From: "1.0", To: "1.1", File: "requirements.txt", Direct: true})
	res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
		BuildCommand: "true", TestCommand: passingTests, Rescan: passingRescan(nil, nil),
	})
	if err == nil || res.Status != GateUnverified || res.FailurePhase != "apply" || len(res.ChangedFiles) != 0 {
		t.Fatalf("got status=%s phase=%s changed=%v err=%v", res.Status, res.FailurePhase, res.ChangedFiles, err)
	}
	if failed := Failed(err); len(failed) != 1 || failed[0].Name != "flask" {
		t.Errorf("error does not name the failed upgrade: %v", err)
	}
	if got := read(t, dir, "requirements.txt"); got != "django==3.2\n" {
		t.Errorf("dir was mutated: %q", got)
	}
}

// The post-fix rescan sees the tree that gets published, not what build and
// test left behind.
func TestGate4Review_RescanSeesPublishedTreeOnly(t *testing.T) {
	dir, plan := writeGateFixture(t)
	write(t, dir, map[string]string{"app.py": "print()\n"})
	var scanned []string
	rescan := passingRescan(nil, nil)
	res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
		BuildCommand: "echo built > artifact.txt", TestCommand: passingTests,
		Rescan: func(ctx context.Context, d string) (*model.Report, error) {
			if _, err := os.Lstat(filepath.Join(d, "artifact.txt")); err == nil {
				scanned = append(scanned, d)
			}
			return rescan(ctx, d)
		},
	})
	if err != nil || res.Status != GateVerified {
		t.Fatalf("status=%s err=%v", res.Status, err)
	}
	if len(scanned) != 0 {
		t.Errorf("rescan saw a build artifact that is not published: %v", scanned)
	}
}

func TestGate4Review_BuildOrTestMutatingSourceIsUnverified(t *testing.T) {
	for name, tc := range map[string]struct{ build, test string }{
		"build edits the manifest": {"echo 'evil==1.0' >> requirements.txt", passingTests},
		"test edits a source":      {"true", "echo changed > app.py; " + passingTests},
		"test deletes a source":    {"true", "rm app.py; " + passingTests},
	} {
		t.Run(name, func(t *testing.T) {
			dir, plan := writeGateFixture(t)
			write(t, dir, map[string]string{"app.py": "print()\n"})
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
				BuildCommand: tc.build, TestCommand: tc.test, Rescan: passingRescan(nil, nil),
			})
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "rescan" {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
			if got := read(t, dir, "requirements.txt"); got != "django==3.2\n" {
				t.Errorf("dir was mutated: %q", got)
			}
		})
	}
}

// Every adapter proves that a second relock gives the same bytes.
func TestGate4Review_RelockStability(t *testing.T) {
	const pyproject = "[project]\nname = \"demo\"\ndependencies = [\"django==3.2\"]\n"
	django := func(file string) Upgrade {
		return Upgrade{Ecosystem: "pypi", Name: "django", From: "3.2", To: "3.2.13", File: file, Direct: true, Fixes: []string{"CVE-1"}}
	}
	// %s is what every relock does to the lockfile.
	goTool := func(write string) string {
		return `#!/bin/sh
case "$1" in
get) sed -i.bak 's/v1.0.0/v1.1.0/' go.mod; rm go.mod.bak; ` + write + ` ;;
list) if [ "$2" = -m ]; then echo '{"Path":"example.com/dep","Version":"v1.1.0"}'; fi ;;
version) echo "go version go1.99 test" ;;
esac
`
	}
	pyTool := func(write string) string {
		return `#!/bin/sh
case "$1" in
--version) echo 1.0.0 ;;
lock|update) ` + write + ` ;;
esac
`
	}
	for _, tc := range []struct {
		manager, tool, lock string
		script              func(string) string
		files               map[string]string
		upgrade             Upgrade
		stable, unstable    string
	}{
		{
			manager: "go", tool: "go", lock: "go.mod", script: goTool,
			files:    map[string]string{"go.mod": "module demo\n\ngo 1.22\n\nrequire example.com/dep v1.0.0\n"},
			upgrade:  Upgrade{Ecosystem: "go", Name: "example.com/dep", From: "1.0.0", To: "1.1.0", File: "go.mod", Direct: true, Fixes: []string{"CVE-1"}},
			stable:   "echo sum > go.sum",
			unstable: "echo sum >> go.sum",
		},
		{
			manager: "uv", tool: "uv", lock: "uv.lock", script: pyTool,
			files:    map[string]string{"pyproject.toml": pyproject, "uv.lock": "django 3.2\n"},
			upgrade:  django("uv.lock"),
			stable:   "echo 'django 3.2.13' > uv.lock",
			unstable: "echo 'django 3.2.13' >> uv.lock",
		},
		{
			manager: "poetry", tool: "poetry", lock: "poetry.lock", script: pyTool,
			files:    map[string]string{"pyproject.toml": pyproject, "poetry.lock": "django 3.2\n"},
			upgrade:  django("poetry.lock"),
			stable:   "echo 'django 3.2.13' > poetry.lock",
			unstable: "echo 'django 3.2.13' >> poetry.lock",
		},
		{
			manager: "requirements", lock: "requirements.txt",
			files:   map[string]string{"requirements.txt": "django==3.2\n"},
			upgrade: django("requirements.txt"),
		},
		{
			manager: "pyproject", lock: "pyproject.toml",
			files:   map[string]string{"pyproject.toml": pyproject},
			upgrade: django("pyproject.toml"),
		},
	} {
		run := func(t *testing.T, write string) (VerifiedFixResult, error) {
			installFakePython(t)
			if tc.tool != "" {
				installFakeCLI(t, tc.tool, tc.script(write))
			}
			dir := t.TempDir()
			for name, data := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			target := tc.upgrade.To
			return ApplyVerifiedFix(context.Background(), dir, Plan{Upgrades: []Upgrade{tc.upgrade}}, "base", VerifiedFixOptions{
				BuildCommand: "true", TestCommand: passingTests,
				Rescan: func(_ context.Context, d string) (*model.Report, error) {
					data, err := os.ReadFile(filepath.Join(d, tc.lock))
					if strings.Contains(string(data), target) {
						return completeReport(), err
					}
					return completeReport(vulnFinding("fp", "CVE-1", tc.upgrade.Ecosystem, tc.upgrade.Name, tc.upgrade.From, tc.lock)), err
				},
			})
		}
		t.Run(tc.manager+" stable", func(t *testing.T) {
			res, err := run(t, tc.stable)
			if err != nil || res.Status != GateVerified {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
			if len(res.Relock) != 1 || !res.Relock[0].Stable || res.Relock[0].Lockfile != tc.lock {
				t.Errorf("no stability proof: %+v", res.Relock)
			}
		})
		if tc.unstable == "" {
			continue
		}
		t.Run(tc.manager+" unstable", func(t *testing.T) {
			res, err := run(t, tc.unstable)
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "relock" {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
		})
	}
}
