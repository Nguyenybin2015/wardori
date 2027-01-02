package fix

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

const passingTests = `echo '{"discovered":1,"passed":1,"failed":0}'`

// fakeJSManager installs a fake package manager. Its lockfile-only relock
// writes newLock; its frozen install runs onInstall.
func fakeJSManager(t *testing.T, tool, version, lockName, newLock, onInstall string) (logPath string) {
	t.Helper()
	logPath = filepath.Join(t.TempDir(), "install.log")
	installFakeCLI(t, tool, fmt.Sprintf(`#!/bin/sh
if [ "$1" = "--version" ]; then echo '%s'; exit 0; fi
case "$*" in
ci\ *|*--frozen-lockfile*|*--immutable*)
printf '%%s YARN_ENABLE_SCRIPTS=%%s\n' "$*" "$YARN_ENABLE_SCRIPTS" >> '%s'
%s
;;
*)
cat > %s <<'LOCK'
%s
LOCK
;;
esac
`, version, logPath, onInstall, lockName, newLock))
	return logPath
}

func lodashProject(t *testing.T, lockName, oldLock string) (string, Plan) {
	t.Helper()
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"package.json": `{"name":"demo","dependencies":{"lodash":"^4.17.15"}}` + "\n",
		lockName:       oldLock,
	})
	return dir, Plan{Upgrades: []Upgrade{{
		Ecosystem: "npm", Name: "lodash", From: "4.17.15", To: "4.17.21", File: lockName, Direct: true, Fixes: []string{"CVE-1"},
	}}}
}

// lockRescan reports the vulnerability until lockName holds the target, and
// anything installed inside the project as a new finding.
func lockRescan(lockName string) RescanFunc {
	return func(_ context.Context, d string) (*model.Report, error) {
		if _, err := os.Lstat(filepath.Join(d, "node_modules")); err == nil {
			return completeReport(vulnFinding("fp-nm", "IN-NODE-MODULES", "npm", "dep", "1.0.0", "node_modules/dep")), nil
		}
		data, _ := os.ReadFile(filepath.Join(d, lockName))
		if strings.Contains(string(data), "4.17.21") {
			return completeReport(), nil
		}
		return completeReport(vulnFinding("fp-1", "CVE-1", "npm", "lodash", "4.17.15", lockName)), nil
	}
}

type jsManagerCase struct {
	name, tool, version, lockName, oldLock, newLock string
	wantArgs                                        string
}

var jsManagerCases = []jsManagerCase{
	{
		name: "npm", tool: "npm", version: "10.9.0", lockName: "package-lock.json",
		oldLock:  `{"name":"demo","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4.17.15"}},"node_modules/lodash":{"version":"4.17.15"}}}`,
		newLock:  `{"name":"demo","lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"^4.17.21"}},"node_modules/lodash":{"version":"4.17.21"}}}`,
		wantArgs: "ci --no-audit --no-fund --no-update-notifier --loglevel=error --ignore-scripts",
	},
	{
		name: "pnpm", tool: "pnpm", version: "9.12.0", lockName: "pnpm-lock.yaml",
		oldLock:  "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.15: {}\n",
		newLock:  "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.21: {}",
		wantArgs: "install --frozen-lockfile --ignore-scripts",
	},
	{
		name: "yarn classic", tool: "yarn", version: "1.22.22", lockName: "yarn.lock",
		oldLock:  "# yarn lockfile v1\nlodash@^4.17.15:\n  version \"4.17.15\"\n",
		newLock:  "# yarn lockfile v1\nlodash@^4.17.21:\n  version \"4.17.21\"",
		wantArgs: "install --frozen-lockfile --non-interactive --no-progress --ignore-scripts",
	},
	{
		name: "yarn berry", tool: "yarn", version: "4.5.0", lockName: "yarn.lock",
		oldLock:  "__metadata:\n  version: 8\n\"lodash@npm:^4.17.15\":\n  version: 4.17.15\n",
		newLock:  "__metadata:\n  version: 8\n\"lodash@npm:^4.17.21\":\n  version: 4.17.21",
		wantArgs: "install --immutable YARN_ENABLE_SCRIPTS=false",
	},
	{
		name: "bun", tool: "bun", version: "1.2.5", lockName: "bun.lock",
		oldLock:  "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"lodash\": [\"lodash@4.17.15\", \"\", {}, \"sha512-old\"],\n  },\n}\n",
		newLock:  "{\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"lodash\": [\"lodash@4.17.21\", \"\", {}, \"sha512-new\"],\n  },\n}",
		wantArgs: "install --frozen-lockfile --ignore-scripts",
	},
}

// Gap 1: build and test must run against the upgraded packages, installed
// without lifecycle scripts, and the installed tree must not reach the rescan.
func TestGate4_InstallUpgradedBeforeBuildAndTest(t *testing.T) {
	for _, tc := range jsManagerCases {
		t.Run(tc.name, func(t *testing.T) {
			logPath := fakeJSManager(t, tc.tool, tc.version, tc.lockName, tc.newLock,
				"mkdir -p node_modules && grep -o '4\\.17\\.21' "+tc.lockName+" > node_modules/installed")
			dir, plan := lodashProject(t, tc.lockName, tc.oldLock)
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
				BuildCommand: "grep -q 4.17.21 node_modules/installed",
				TestCommand:  "grep -q 4.17.21 node_modules/installed && " + passingTests,
				Rescan:       lockRescan(tc.lockName),
			})
			if err != nil || res.Status != GateVerified {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
			logged, _ := os.ReadFile(logPath)
			if !strings.Contains(string(logged), tc.wantArgs) {
				t.Errorf("install = %q, want %q", logged, tc.wantArgs)
			}
			if tc.name == "yarn berry" && strings.Contains(string(logged), "--ignore-scripts") {
				t.Errorf("Yarn Berry has no --ignore-scripts: %q", logged)
			}
		})
	}

	t.Run("pypi installs into a virtual environment that build and test see", func(t *testing.T) {
		dir, plan := writeGateFixture(t)
		res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
			BuildCommand: `grep -q requirements.txt "$VIRTUAL_ENV/installed"`,
			TestCommand:  `grep -q requirements.txt "$VIRTUAL_ENV/installed" && ` + passingTests,
			Rescan:       passingRescan(nil, nil),
		})
		if err != nil || res.Status != GateVerified {
			t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
		}
	})
}

func TestGate4_InstallFailureFailsClosed(t *testing.T) {
	npm := jsManagerCases[0]
	for name, tc := range map[string]struct{ onInstall, wantErr string }{
		"install exits non-zero":  {"echo 'registry https://u:hunter2@r.example down' >&2; exit 1", "install upgraded dependencies"},
		"install rewrites a file": {"echo '{}' > package-lock.json", "package-lock.json"},
	} {
		t.Run(name, func(t *testing.T) {
			fakeJSManager(t, npm.tool, npm.version, npm.lockName, npm.newLock, tc.onInstall)
			dir, plan := lodashProject(t, npm.lockName, npm.oldLock)
			ran := filepath.Join(t.TempDir(), "ran")
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
				BuildCommand: "touch '" + ran + "'",
				TestCommand:  "touch '" + ran + "'; " + passingTests,
				Rescan:       lockRescan(npm.lockName),
			})
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "install" || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("secret in error: %v", err)
			}
			if _, statErr := os.Stat(ran); !os.IsNotExist(statErr) {
				t.Errorf("build or test ran after a failed install")
			}
			if read(t, dir, npm.lockName) != npm.oldLock {
				t.Errorf("lockfile in the project changed")
			}
		})
	}
}

// installFakePython makes virtual environments whose pip only records its
// arguments, so that no test installs from the network.
func installFakePython(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	script := `#!/bin/sh
mkdir -p "$3/bin"
printf '#!/bin/sh\necho "$@" > "%s/installed"\n' "$3" > "$3/bin/python"
chmod +x "$3/bin/python"
`
	if err := os.WriteFile(filepath.Join(bin, "python3"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}
