package fix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func completeReport(findings ...model.Finding) *model.Report {
	return &model.Report{
		SchemaVersion: 1,
		TargetType:    "directory",
		Scanners: []model.ScannerRun{
			{Name: "osv-scanner", Kinds: []model.Kind{model.KindSCA}, Status: "ok"},
			{Name: "trivy", Kinds: []model.Kind{model.KindSCA, model.KindIaC, model.KindLicense}, Status: "ok"},
			{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "ok"},
			{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
			{Name: "coverage", Kinds: []model.Kind{}, Status: "ok"},
		},
		Findings: findings,
	}
}

func vulnFinding(fp, rule, eco, pkg, ver, file string) model.Finding {
	return model.Finding{
		Fingerprint: fp,
		Kind:        model.KindSCA,
		RuleID:      rule,
		Severity:    model.High,
		Sources:     []string{"osv-scanner"},
		Package: &model.Package{
			Ecosystem: eco,
			Name:      pkg,
			Version:   ver,
			File:      file,
			Direct:    true,
		},
	}
}

func writeGateFixture(t *testing.T) (string, Plan) {
	t.Helper()
	installFakePython(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"requirements.txt": "django==3.2\n",
	})
	plan := Plan{Upgrades: []Upgrade{{
		Ecosystem: "pypi",
		Name:      "django",
		From:      "3.2",
		To:        "3.2.13",
		File:      "requirements.txt",
		Direct:    true,
		Fixes:     []string{"CVE-2026-0001"},
	}}}
	return dir, plan
}

func passingRescan(baseFindings []model.Finding, patchedFindings []model.Finding) RescanFunc {
	return func(_ context.Context, dir string) (*model.Report, error) {
		data, err := os.ReadFile(filepath.Join(dir, "requirements.txt"))
		if err != nil {
			return nil, err
		}
		if strings.Contains(string(data), "django==3.2.13") {
			return completeReport(patchedFindings...), nil
		}
		return completeReport(baseFindings...), nil
	}
}

// Case 1: Table-driven npm, pnpm, Yarn Classic, and Yarn Berry relock calls
// all disable lifecycle scripts; assert exact args/env and no fallback runs scripts.
func TestGate4_Case01_JSRelockDisablesLifecycleScripts(t *testing.T) {
	t.Run("supported managers pass script-disabling flags and env", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			tool        string
			lockfile    string
			initialLock string
			script      func(logPath string) string
			wantArgs    []string
			wantEnv     []string
		}{
			{
				name:        "npm",
				tool:        "npm",
				lockfile:    "package-lock.json",
				initialLock: `{"name":"demo","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4.17.15"}},"node_modules/lodash":{"version":"4.17.15"}}}`,
				script: func(logPath string) string {
					return fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "10.9.0"; exit 0; fi
printf 'ARGS=%%s\n' "$*" >> '%s'
cat > package-lock.json <<'EOF'
{"name":"demo","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4.17.21"}},"node_modules/lodash":{"version":"4.17.21"}}}
EOF
`, logPath)
				},
				wantArgs: []string{"install", "--package-lock-only", "--ignore-scripts"},
			},
			{
				name:        "pnpm",
				tool:        "pnpm",
				lockfile:    "pnpm-lock.yaml",
				initialLock: "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.15: {}\n",
				script: func(logPath string) string {
					return fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "9.12.0"; exit 0; fi
printf 'ARGS=%%s\n' "$*" >> '%s'
printf 'lockfileVersion: "9.0"\npackages:\n  lodash@4.17.21: {}\n' > pnpm-lock.yaml
`, logPath)
				},
				wantArgs: []string{"install", "--lockfile-only", "--ignore-scripts"},
			},
			{
				name:        "yarn classic",
				tool:        "yarn",
				lockfile:    "yarn.lock",
				initialLock: "# yarn lockfile v1\nlodash@^4.17.15:\n  version \"4.17.15\"\n",
				script: func(logPath string) string {
					return fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.22.22"; exit 0; fi
printf 'ARGS=%%s\nYARN_ENABLE_SCRIPTS=%%s\n' "$*" "$YARN_ENABLE_SCRIPTS" >> '%s'
printf '# yarn lockfile v1\nlodash@^4.17.21:\n  version "4.17.21"\n' > yarn.lock
`, logPath)
				},
				wantArgs: []string{"install", "--ignore-scripts"},
				wantEnv:  []string{"YARN_ENABLE_SCRIPTS=false"},
			},
			{
				name:        "yarn berry",
				tool:        "yarn",
				lockfile:    "yarn.lock",
				initialLock: "__metadata:\n  version: 8\n\"lodash@npm:^4.17.15\":\n  version: 4.17.15\n",
				script: func(logPath string) string {
					return fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "4.5.0"; exit 0; fi
printf 'ARGS=%%s\nYARN_ENABLE_SCRIPTS=%%s\n' "$*" "$YARN_ENABLE_SCRIPTS" >> '%s'
printf '__metadata:\n  version: 8\n"lodash@npm:^4.17.21":\n  version: 4.17.21\n' > yarn.lock
`, logPath)
				},
				wantArgs: []string{"install", "--mode=update-lockfile", "--ignore-scripts"},
				wantEnv:  []string{"YARN_ENABLE_SCRIPTS=false"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				logPath := filepath.Join(t.TempDir(), "invocations.log")
				installFakeCLI(t, tc.tool, tc.script(logPath))
				dir := t.TempDir()
				write(t, dir, map[string]string{
					"package.json": `{"name":"demo","scripts":{"postinstall":"touch pwned"},"dependencies":{"lodash":"^4.17.15"}}` + "\n",
					tc.lockfile:    tc.initialLock,
				})
				plan := Plan{Upgrades: []Upgrade{{
					Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: tc.lockfile, Direct: true, Fixes: []string{"CVE-1"},
				}}}
				res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base-sha", VerifiedFixOptions{
					BuildCommand: "true",
					TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
					Rescan: func(_ context.Context, d string) (*model.Report, error) {
						data, _ := os.ReadFile(filepath.Join(d, tc.lockfile))
						if strings.Contains(string(data), "4.17.21") {
							return completeReport(), nil
						}
						return completeReport(vulnFinding("fp-1", "CVE-1", "npm", "lodash", "4.17.15", tc.lockfile)), nil
					},
				})
				if err != nil || res.Status != GateVerified {
					t.Fatalf("ApplyVerifiedFix(%s) status=%s err=%v", tc.name, res.Status, err)
				}
				raw, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatalf("missing invocation log: %v", err)
				}
				logged := string(raw)
				for _, arg := range tc.wantArgs {
					if !strings.Contains(logged, arg) {
						t.Errorf("%s log missing arg %q:\n%s", tc.name, arg, logged)
					}
				}
				for _, env := range tc.wantEnv {
					if !strings.Contains(logged, env) {
						t.Errorf("%s log missing env %q:\n%s", tc.name, env, logged)
					}
				}
				if len(res.Relock) != 1 || !res.Relock[0].Stable || !strings.Contains(res.Relock[0].Command, "--ignore-scripts") {
					t.Errorf("unexpected Relock metadata: %+v", res.Relock)
				}
			})
		}
	})

	t.Run("yarn berry rejecting --ignore-scripts refuses without retry", func(t *testing.T) {
		countPath := filepath.Join(t.TempDir(), "calls.log")
		installFakeCLI(t, "yarn", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "4.5.0"; exit 0; fi
printf '%%s\n' "$*" >> '%s'
for a in "$@"; do
  if [ "$a" = "--ignore-scripts" ]; then
    echo "Unknown Syntax Error: Unsupported option name --ignore-scripts" >&2
    exit 1
  fi
done
echo "fallback mutated" > yarn.lock
`, countPath))
		dir := t.TempDir()
		origLock := "__metadata:\n  version: 8\n\"lodash@npm:^4.17.15\":\n  version: 4.17.15\n"
		write(t, dir, map[string]string{
			"package.json": `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
			"yarn.lock":    origLock,
		})
		plan := Plan{Upgrades: []Upgrade{{
			Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "yarn.lock", Direct: true,
		}}}
		changed, err := Apply(context.Background(), dir, plan)
		if err == nil || len(changed) != 0 {
			t.Fatalf("expected failure when yarn berry rejects --ignore-scripts, got changed=%v err=%v", changed, err)
		}
		calls, _ := os.ReadFile(countPath)
		lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
		if len(lines) != 1 {
			t.Errorf("expected exactly 1 install attempt (no fallback retry), got %d:\n%s", len(lines), string(calls))
		}
		if read(t, dir, "yarn.lock") != origLock {
			t.Errorf("yarn.lock was mutated")
		}
	})
}

// Case 2: Bun adapter passes --ignore-scripts, or unsupported Bun version/lockfile
// is refused without invoking a mutating fallback.
func TestGate4_Case02_BunAdapterSafeOrRefused(t *testing.T) {
	t.Run("supported bun text lockfile passes --lockfile-only --ignore-scripts", func(t *testing.T) {
		logPath := filepath.Join(t.TempDir(), "bun.log")
		installFakeCLI(t, "bun", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.2.5"; exit 0; fi
printf 'ARGS=%%s\n' "$*" >> '%s'
cat > bun.lock <<'EOF'
{
  "lockfileVersion": 1,
  "packages": {
    "lodash": ["lodash@4.17.21", "", {}, "sha512-abc"],
  },
}
EOF
`, logPath))
		dir := t.TempDir()
		write(t, dir, map[string]string{
			"package.json": `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
			"bun.lock":     "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"lodash\": [\"lodash@4.17.15\", \"\", {}, \"sha512-old\"],\n  },\n}\n",
		})
		plan := Plan{Upgrades: []Upgrade{{
			Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "bun.lock", Direct: true, Fixes: []string{"CVE-BUN-1"},
		}}}
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base-sha", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `echo '{"discovered":2,"passed":2,"failed":0}'`,
			Rescan: func(_ context.Context, d string) (*model.Report, error) {
				data, _ := os.ReadFile(filepath.Join(d, "bun.lock"))
				if strings.Contains(string(data), "4.17.21") {
					return completeReport(), nil
				}
				return completeReport(vulnFinding("fp-bun", "CVE-BUN-1", "npm", "lodash", "4.17.15", "bun.lock")), nil
			},
		})
		if err != nil || res.Status != GateVerified {
			t.Fatalf("ApplyVerifiedFix(bun) status=%s err=%v", res.Status, err)
		}
		logged, _ := os.ReadFile(logPath)
		for _, want := range []string{"install", "--lockfile-only", "--ignore-scripts"} {
			if !strings.Contains(string(logged), want) {
				t.Errorf("bun invocation missing %q:\n%s", want, logged)
			}
		}
	})

	t.Run("unsupported bun version refused without calling install", func(t *testing.T) {
		installLog := filepath.Join(t.TempDir(), "bun-install.log")
		installFakeCLI(t, "bun", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo "1.1.38"; exit 0; fi
echo "INSTALL_RAN $*" >> '%s'
`, installLog))
		dir := t.TempDir()
		orig := `{"lockfileVersion": 1, "packages": {"lodash": ["lodash@4.17.15"]}}` + "\n"
		write(t, dir, map[string]string{
			"package.json": `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
			"bun.lock":     orig,
		})
		plan := Plan{Upgrades: []Upgrade{{
			Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "bun.lock", Direct: true,
		}}}
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base-sha", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
			Rescan:       func(_ context.Context, _ string) (*model.Report, error) { return completeReport(), nil },
		})
		if err == nil || res.Status != GateUnverified {
			t.Fatalf("expected UNVERIFIED for unsupported bun version, got status=%s err=%v", res.Status, err)
		}
		if _, statErr := os.Stat(installLog); !os.IsNotExist(statErr) {
			t.Errorf("bun install must not be invoked on unsupported version")
		}
		if read(t, dir, "bun.lock") != orig {
			t.Errorf("bun.lock was mutated")
		}
		filtered := FilterAvailableTools(plan)
		if len(filtered.Upgrades) != 0 || len(filtered.Manual) != 1 || !strings.Contains(filtered.Manual[0].Reason, "--ignore-scripts") {
			t.Errorf("FilterAvailableTools should move unsupported bun to Manual: %+v", filtered)
		}
	})

	t.Run("binary bun.lockb refused without invoking bun", func(t *testing.T) {
		installLog := filepath.Join(t.TempDir(), "bun-bin.log")
		installFakeCLI(t, "bun", fmt.Sprintf("#!/bin/sh\necho RAN >> '%s'\n", installLog))
		dir := t.TempDir()
		write(t, dir, map[string]string{
			"package.json": `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
			"bun.lockb":    "binary-data",
		})
		r := &model.Report{Findings: []model.Finding{
			vulnFinding("fp-b", "CVE-B", "npm", "lodash", "4.17.15", "bun.lockb"),
		}}
		r.Findings[0].Package.FixedVersion = "4.17.21"
		built := BuildPlan(r, false)
		if len(built.Upgrades) != 0 || len(built.Manual) != 1 {
			t.Fatalf("bun.lockb must remain manual in BuildPlan, got %+v", built)
		}
		changed, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{{
			Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "bun.lockb", Direct: true,
		}}})
		if err == nil || len(changed) != 0 {
			t.Fatalf("expected bun.lockb Apply refusal, got changed=%v err=%v", changed, err)
		}
		if _, statErr := os.Stat(installLog); !os.IsNotExist(statErr) {
			t.Errorf("bun must not be invoked for bun.lockb")
		}
	})
}

// Case 3: Lockfile malformed, unstable on second relock, or dirty outside the
// manifest/lockfile allowlist blocks with UNVERIFIED.
func TestGate4_Case03_CleanRelockGuards(t *testing.T) {
	t.Run("malformed lockfile blocks with UNVERIFIED", func(t *testing.T) {
		installFakeCLI(t, "pnpm", "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 9.12.0; exit 0; fi\nprintf ':::not: valid: [yaml\n' > pnpm-lock.yaml\n")
		dir := t.TempDir()
		write(t, dir, map[string]string{
			"package.json":   `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
			"pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.15: {}\n",
		})
		plan := Plan{Upgrades: []Upgrade{{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "pnpm-lock.yaml", Direct: true}}}
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
			Rescan:       func(_ context.Context, _ string) (*model.Report, error) { return completeReport(), nil },
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "relock" {
			t.Fatalf("want UNVERIFIED phase=relock, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
	})

	t.Run("unstable lockfile on second relock blocks with UNVERIFIED", func(t *testing.T) {
		counterFile := filepath.Join(t.TempDir(), "count")
		installFakeCLI(t, "pnpm", fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo 9.12.0; exit 0; fi
n=0
if [ -f '%s' ]; then n=$(cat '%s'); fi
n=$((n + 1))
echo "$n" > '%s'
printf 'lockfileVersion: "9.0"\npackages:\n  lodash@4.17.21:\n    run: %%s\n' "$n" > pnpm-lock.yaml
`, counterFile, counterFile, counterFile))
		dir := t.TempDir()
		origLock := "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.15: {}\n"
		write(t, dir, map[string]string{
			"package.json":   `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
			"pnpm-lock.yaml": origLock,
		})
		plan := Plan{Upgrades: []Upgrade{{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "pnpm-lock.yaml", Direct: true}}}
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
			Rescan:       func(_ context.Context, _ string) (*model.Report, error) { return completeReport(), nil },
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "relock" {
			t.Fatalf("want UNVERIFIED phase=relock for unstable lockfile, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
		if read(t, dir, "pnpm-lock.yaml") != origLock {
			t.Errorf("caller dir mutated despite unstable relock")
		}
	})

	t.Run("dirty file outside allowlist blocks with UNVERIFIED", func(t *testing.T) {
		installFakeCLI(t, "go", `#!/bin/sh
case "$1" in
  get)
    printf 'module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.8\n' > go.mod
    printf 'golang.org/x/text v0.3.8 h1:abc=\n' > go.sum
    printf 'stray generated file\n' > stray.txt
    exit 0
    ;;
  list)
    printf '{"Path":"golang.org/x/text","Version":"v0.3.8"}\n'
    exit 0
    ;;
  version)
    echo "go version go1.25.5 linux/amd64"
    exit 0
    ;;
esac
`)
		dir := t.TempDir()
		origMod := "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n"
		write(t, dir, map[string]string{
			"go.mod": origMod,
		})
		plan := Plan{Upgrades: []Upgrade{{Ecosystem: "go", Name: "golang.org/x/text", From: "v0.3.0", To: "v0.3.8", File: "go.mod", Direct: true}}}
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
			Rescan:       func(_ context.Context, _ string) (*model.Report, error) { return completeReport(), nil },
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "relock" {
			t.Fatalf("want UNVERIFIED phase=relock for dirty worktree, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
		if read(t, dir, "go.mod") != origMod || exists(dir, "stray.txt") {
			t.Errorf("caller dir mutated on dirty relock")
		}
	})

	t.Run("git diff --check failure blocks with UNVERIFIED", func(t *testing.T) {
		installFakeCLI(t, "pnpm", "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 9.12.0; exit 0; fi\nprintf 'lockfileVersion: \"9.0\"\npackages:\n  lodash@4.17.21: {}   \n' > pnpm-lock.yaml\n")
		dir := t.TempDir()
		write(t, dir, map[string]string{
			"package.json":   `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
			"pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.15: {}\n",
		})
		plan := Plan{Upgrades: []Upgrade{{Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: "pnpm-lock.yaml", Direct: true}}}
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
			Rescan:       func(_ context.Context, _ string) (*model.Report, error) { return completeReport(), nil },
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "relock" {
			t.Fatalf("want UNVERIFIED phase=relock for trailing whitespace diff --check, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
	})
}

// Case 4: Build success and test success with positive discovered count permits gate to continue.
func TestGate4_Case04_BuildAndTestSuccessContinues(t *testing.T) {
	dir, plan := writeGateFixture(t)
	baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
	res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
		BuildCommand: `grep -q "django==3.2.13" requirements.txt`,
		TestCommand:  `printf '=== RUN TestA\n--- PASS: TestA (0.00s)\n=== RUN TestB\n--- PASS: TestB (0.00s)\nPASS\n'`,
		Rescan:       passingRescan([]model.Finding{baseF}, nil),
	})
	if err != nil || res.Status != GateVerified {
		t.Fatalf("got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
	}
	if !res.Build.Started || res.Build.ExitCode != 0 {
		t.Errorf("unexpected build result: %+v", res.Build)
	}
	if !res.Test.Started || res.Test.ExitCode != 0 || res.Test.Discovered != 2 || res.Test.Passed != 2 || res.Test.Failed != 0 {
		t.Errorf("unexpected test result: %+v", res.Test)
	}
}

// Case 5: Missing build or test command is UNVERIFIED.
func TestGate4_Case05_MissingBuildOrTestCommand(t *testing.T) {
	for _, tc := range []struct {
		name  string
		build string
		test  string
	}{
		{"missing build", "", `echo '{"discovered":1,"passed":1,"failed":0}'`},
		{"missing test", "true", ""},
		{"both missing", "", ""},
		{"whitespace only", "   ", "\t"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, plan := writeGateFixture(t)
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
				BuildCommand: tc.build,
				TestCommand:  tc.test,
				Rescan:       func(_ context.Context, _ string) (*model.Report, error) { return completeReport(), nil },
			})
			if err == nil || res.Status != GateUnverified {
				t.Fatalf("want UNVERIFIED, got status=%s err=%v", res.Status, err)
			}
			if read(t, dir, "requirements.txt") != "django==3.2\n" {
				t.Errorf("caller dir was mutated")
			}
		})
	}
}

// Case 6: Test command exits zero but discovers zero tests is UNVERIFIED.
func TestGate4_Case06_ZeroDiscoveredTestsIsUnverified(t *testing.T) {
	for _, cmd := range []string{
		"true",
		`echo "ok"`,
		`echo "collected 0 items"`,
		`echo '{"discovered":0,"passed":0,"failed":0}'`,
		`echo "?   example.com/pkg [no test files]"`,
	} {
		t.Run(cmd, func(t *testing.T) {
			dir, plan := writeGateFixture(t)
			baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
				BuildCommand: "true",
				TestCommand:  cmd,
				Rescan:       passingRescan([]model.Finding{baseF}, nil),
			})
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "test" {
				t.Fatalf("want UNVERIFIED phase=test for %q, got status=%s phase=%s err=%v", cmd, res.Status, res.FailurePhase, err)
			}
			if res.Test.Discovered != 0 {
				t.Errorf("Discovered = %d, want 0", res.Test.Discovered)
			}
			if read(t, dir, "requirements.txt") != "django==3.2\n" {
				t.Errorf("caller dir was mutated")
			}
		})
	}
}

// Case 7: Build failure and test failure independently block the gate.
func TestGate4_Case07_BuildAndTestFailuresIndependent(t *testing.T) {
	t.Run("build failure blocks and skips test", func(t *testing.T) {
		dir, plan := writeGateFixture(t)
		baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
			BuildCommand: "echo 'compile error' >&2; exit 2",
			TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
			Rescan:       passingRescan([]model.Finding{baseF}, nil),
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "build" {
			t.Fatalf("want UNVERIFIED phase=build, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
		if !res.Build.Started || res.Build.ExitCode != 2 || res.Test.Started {
			t.Errorf("unexpected command results: build=%+v test=%+v", res.Build, res.Test)
		}
		if read(t, dir, "requirements.txt") != "django==3.2\n" {
			t.Errorf("caller dir mutated")
		}
	})

	t.Run("test failure blocks after build passes", func(t *testing.T) {
		dir, plan := writeGateFixture(t)
		baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `printf -- '--- PASS: TestA (0.00s)\n--- FAIL: TestB (0.00s)\nFAIL\n'; exit 1`,
			Rescan:       passingRescan([]model.Finding{baseF}, nil),
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "test" {
			t.Fatalf("want UNVERIFIED phase=test, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
		if !res.Build.Started || res.Build.ExitCode != 0 || !res.Test.Started || res.Test.ExitCode != 1 || res.Test.Failed != 1 {
			t.Errorf("unexpected command results: build=%+v test=%+v", res.Build, res.Test)
		}
		if read(t, dir, "requirements.txt") != "django==3.2\n" {
			t.Errorf("caller dir mutated")
		}
	})
}

// Case 8: Build and test timeout independently block the gate and terminate the child.
func TestGate4_Case08_BuildAndTestTimeoutsTerminateChild(t *testing.T) {
	t.Run("build timeout", func(t *testing.T) {
		dir, plan := writeGateFixture(t)
		marker := filepath.Join(t.TempDir(), "survived-build")
		baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
			BuildCommand: fmt.Sprintf(`(sleep 2; touch '%s') & wait`, marker),
			TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
			Timeout:      150 * time.Millisecond,
			Rescan:       passingRescan([]model.Finding{baseF}, nil),
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "build" || !res.Build.TimedOut {
			t.Fatalf("want build timeout UNVERIFIED, got status=%s phase=%s build=%+v err=%v", res.Status, res.FailurePhase, res.Build, err)
		}
		time.Sleep(300 * time.Millisecond)
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Errorf("build child process survived timeout")
		}
	})

	t.Run("test timeout", func(t *testing.T) {
		dir, plan := writeGateFixture(t)
		marker := filepath.Join(t.TempDir(), "survived-test")
		baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  fmt.Sprintf(`(sleep 2; touch '%s') & wait`, marker),
			Timeout:      150 * time.Millisecond,
			Rescan:       passingRescan([]model.Finding{baseF}, nil),
		})
		if err == nil || res.Status != GateUnverified || res.FailurePhase != "test" || !res.Test.TimedOut {
			t.Fatalf("want test timeout UNVERIFIED, got status=%s phase=%s test=%+v err=%v", res.Status, res.FailurePhase, res.Test, err)
		}
		time.Sleep(300 * time.Millisecond)
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Errorf("test child process survived timeout")
		}
	})
}

// Case 9: Rescan error, missing required kind, scanner partial error,
// unreadable/unlocked coverage, and explicit unknown-incomplete each block the gate.
func TestGate4_Case09_IncompleteRescanBlocksGate(t *testing.T) {
	baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
	cases := []struct {
		name   string
		rescan func(isPatched bool) (*model.Report, error)
	}{
		{
			name: "rescan returns error",
			rescan: func(isPatched bool) (*model.Report, error) {
				if !isPatched {
					return completeReport(baseF), nil
				}
				return nil, errors.New("scanner crashed")
			},
		},
		{
			name: "missing required kind (secret)",
			rescan: func(isPatched bool) (*model.Report, error) {
				if !isPatched {
					return completeReport(baseF), nil
				}
				r := completeReport()
				r.Scanners = slices.DeleteFunc(r.Scanners, func(s model.ScannerRun) bool { return s.Name == "gitleaks" })
				return r, nil
			},
		},
		{
			name: "scanner partial error",
			rescan: func(isPatched bool) (*model.Report, error) {
				if !isPatched {
					return completeReport(baseF), nil
				}
				r := completeReport()
				r.Scanners[2].Error = "timed out on 3 files"
				return r, nil
			},
		},
		{
			name: "unreadable or unlocked coverage gap",
			rescan: func(isPatched bool) (*model.Report, error) {
				if !isPatched {
					return completeReport(baseF), nil
				}
				r := completeReport()
				r.Scanners[4].Error = "dependencies not checked, versions are not pinned by a lockfile: app/package.json"
				return r, nil
			},
		},
		{
			name: "explicit UNKNOWN_INCOMPLETE state",
			rescan: func(isPatched bool) (*model.Report, error) {
				if !isPatched {
					return completeReport(baseF), nil
				}
				r := completeReport()
				r.Scanners = append(r.Scanners, model.ScannerRun{Name: "custom", Status: "UNKNOWN_INCOMPLETE", Error: "UNKNOWN_INCOMPLETE"})
				return r, nil
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, plan := writeGateFixture(t)
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
				BuildCommand: "true",
				TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
				Rescan: func(_ context.Context, d string) (*model.Report, error) {
					data, _ := os.ReadFile(filepath.Join(d, "requirements.txt"))
					return tc.rescan(strings.Contains(string(data), "django==3.2.13"))
				},
			})
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "rescan" {
				t.Fatalf("%s: want UNVERIFIED phase=rescan, got status=%s phase=%s err=%v", tc.name, res.Status, res.FailurePhase, err)
			}
			if read(t, dir, "requirements.txt") != "django==3.2\n" {
				t.Errorf("%s: caller dir was mutated", tc.name)
			}
		})
	}
}

// Case 10: A newly introduced finding blocks the gate and discards the candidate patch.
func TestGate4_Case10_NewFindingBlocksAndDiscards(t *testing.T) {
	dir, plan := writeGateFixture(t)
	baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
	newF := vulnFinding("fp-new", "CVE-2026-9999", "pypi", "django", "3.2.13", "requirements.txt")
	res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
		BuildCommand: "true",
		TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
		Rescan:       passingRescan([]model.Finding{baseF}, []model.Finding{newF}),
	})
	if err == nil || res.Status != GateUnverified || res.FailurePhase != "rescan" {
		t.Fatalf("want UNVERIFIED phase=rescan on regression, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
	}
	if read(t, dir, "requirements.txt") != "django==3.2\n" {
		t.Errorf("candidate patch was not discarded: %q", read(t, dir, "requirements.txt"))
	}
}

// Case 11: A planned CVE/rule still present after rescan blocks the gate.
func TestGate4_Case11_PlannedFixStillPresentBlocksGate(t *testing.T) {
	dir, plan := writeGateFixture(t)
	baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
	stillPresent := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2.13", "requirements.txt")
	res, err := ApplyVerifiedFix(context.Background(), dir, plan, "abc123", VerifiedFixOptions{
		BuildCommand: "true",
		TestCommand:  `echo '{"discovered":1,"passed":1,"failed":0}'`,
		Rescan:       passingRescan([]model.Finding{baseF}, []model.Finding{stillPresent}),
	})
	if err == nil || res.Status != GateUnverified || res.FailurePhase != "rescan" {
		t.Fatalf("want UNVERIFIED phase=rescan when planned CVE remains, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
	}
	if read(t, dir, "requirements.txt") != "django==3.2\n" {
		t.Errorf("caller dir mutated when planned CVE remained")
	}
}

// Case 12: Complete before/after reports with no new findings and all planned
// fixes absent produce VERIFIED and a stable Coverage Receipt digest.
func TestGate4_Case12_CompleteReportsProduceVerifiedAndStableDigest(t *testing.T) {
	baseF := vulnFinding("fp-1", "CVE-2026-0001", "pypi", "django", "3.2", "requirements.txt")
	preExisting := vulnFinding("fp-keep", "CVE-2025-0000", "pypi", "flask", "1.0", "requirements.txt")
	runOnce := func() VerifiedFixResult {
		dir, plan := writeGateFixture(t)
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base-sha-1", VerifiedFixOptions{
			BuildCommand: "true",
			TestCommand:  `echo '{"discovered":3,"passed":3,"failed":0}'`,
			Rescan:       passingRescan([]model.Finding{baseF, preExisting}, []model.Finding{preExisting}),
		})
		if err != nil || res.Status != GateVerified {
			t.Fatalf("want VERIFIED, got status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
		if read(t, dir, "requirements.txt") != "django==3.2.13\n" {
			t.Errorf("verified change not written to dir")
		}
		return res
	}
	r1 := runOnce()
	r2 := runOnce()
	if r1.CoverageReceipt.Digest == "" || r1.CoverageReceipt.Digest != r2.CoverageReceipt.Digest {
		t.Fatalf("expected non-empty stable digest: %q vs %q", r1.CoverageReceipt.Digest, r2.CoverageReceipt.Digest)
	}
	if !slices.Equal(r1.CoverageReceipt.CompleteKinds, RequiredDirectoryKinds()) {
		t.Errorf("CompleteKinds = %v, want %v", r1.CoverageReceipt.CompleteKinds, RequiredDirectoryKinds())
	}
}

// Case 13: Coverage Receipt digest is invariant to input ordering and changes
// when scanner coverage or patched tree changes.
func TestGate4_Case13_CoverageReceiptDeterminismAndSensitivity(t *testing.T) {
	f1 := vulnFinding("fp-a", "CVE-A", "pypi", "a", "1.0", "requirements.txt")
	f2 := vulnFinding("fp-b", "CVE-B", "pypi", "b", "1.0", "requirements.txt")

	repA := &model.Report{
		Scanners: []model.ScannerRun{
			{Name: "trivy", Kinds: []model.Kind{model.KindLicense, model.KindSCA, model.KindIaC}, Status: "ok"},
			{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
			{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "ok"},
		},
		Findings: []model.Finding{f1, f2},
	}
	repB := &model.Report{
		Scanners: []model.ScannerRun{
			{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "ok"},
			{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
			{Name: "trivy", Kinds: []model.Kind{model.KindIaC, model.KindLicense, model.KindSCA}, Status: "ok"},
		},
		Findings: []model.Finding{f2, f1},
	}

	kindsA := []model.Kind{model.KindSCA, model.KindCode, model.KindIaC, model.KindSecret, model.KindLicense}
	kindsB := []model.Kind{model.KindLicense, model.KindSecret, model.KindIaC, model.KindCode, model.KindSCA}

	recA := BuildCoverageReceipt("base-sha", "tree-sha-1", repA, kindsA)
	recB := BuildCoverageReceipt("base-sha", "tree-sha-1", repB, kindsB)
	if recA.Digest == "" || recA.Digest != recB.Digest {
		t.Fatalf("digest must be invariant to input ordering: %q != %q", recA.Digest, recB.Digest)
	}

	recTreeChanged := BuildCoverageReceipt("base-sha", "tree-sha-2", repA, kindsA)
	if recTreeChanged.Digest == recA.Digest {
		t.Errorf("digest must change when patched tree changes")
	}

	repCovChanged := &model.Report{
		Scanners: []model.ScannerRun{
			{Name: "trivy", Kinds: []model.Kind{model.KindSCA, model.KindIaC}, Status: "ok"},
			{Name: "gitleaks", Kinds: []model.Kind{model.KindSecret}, Status: "ok"},
			{Name: "opengrep", Kinds: []model.Kind{model.KindCode}, Status: "ok"},
		},
		Findings: []model.Finding{f1, f2},
	}
	recCovChanged := BuildCoverageReceipt("base-sha", "tree-sha-1", repCovChanged, kindsA)
	if recCovChanged.Digest == recA.Digest {
		t.Errorf("digest must change when scanner coverage changes")
	}
}
