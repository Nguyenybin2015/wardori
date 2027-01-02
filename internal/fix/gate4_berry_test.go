package fix

import (
	"context"
	"os"
	"strings"
	"testing"
)

// YARN_ENABLE_SCRIPTS=false does not stop workspace scripts or packages marked
// as built, so the gate refuses to install a project that has them.
func TestGate4Berry_ScriptsThatIgnoreEnableScripts(t *testing.T) {
	berry := jsManagerCases[3]
	const (
		root      = `{"name":"demo","workspaces":["packages/*"],"dependencies":{"lodash":"^4.17.15"}}`
		workspace = "\n\"a@workspace:packages/a\":\n  version: 0.0.0-use.local\n  resolution: \"a@workspace:packages/a\""
	)
	for name, tc := range map[string]struct {
		files map[string]string
		ok    bool
	}{
		"plain workspace":     {files: map[string]string{"packages/a/package.json": `{"name":"a","scripts":{"test":"x"},"dependenciesMeta":{"lodash":{"built":false}}}`}, ok: true},
		"root preinstall":     {files: map[string]string{"package.json": `{"scripts":{"preinstall":"x"},"dependencies":{"lodash":"^4.17.15"}}`}},
		"root postinstall":    {files: map[string]string{"package.json": `{"scripts":{"postinstall":"x"},"dependencies":{"lodash":"^4.17.15"}}`}},
		"workspace install":   {files: map[string]string{"packages/a/package.json": `{"name":"a","scripts":{"install":"x"}}`}},
		"built dependency":    {files: map[string]string{"package.json": `{"dependencies":{"lodash":"^4.17.15"},"dependenciesMeta":{"lodash@4.17.21":{"built":true}}}`}},
		"built in yarnrc":     {files: map[string]string{".yarnrc.yml": "packageExtensions:\n  a@*:\n    dependenciesMeta:\n      b:\n        built: true\n"}},
		"unreadable yarnrc":   {files: map[string]string{".yarnrc.yml": "a: [\n"}},
		"workspace not found": {files: map[string]string{}},
	} {
		t.Run(name, func(t *testing.T) {
			logPath := fakeJSManager(t, berry.tool, berry.version, berry.lockName, berry.newLock+workspace, "")
			dir, plan := lodashProject(t, berry.lockName, berry.oldLock+workspace)
			files := map[string]string{"package.json": root, "packages/a/package.json": `{"name":"a"}`}
			if name == "workspace not found" {
				delete(files, "packages/a/package.json")
			}
			for file, data := range tc.files {
				files[file] = data
			}
			write(t, dir, files)
			res, err := ApplyVerifiedFix(context.Background(), dir, plan, "base", VerifiedFixOptions{
				BuildCommand: "true", TestCommand: passingTests, Rescan: lockRescan(berry.lockName),
			})
			logged, _ := os.ReadFile(logPath)
			if tc.ok {
				if err != nil || res.Status != GateVerified || len(logged) == 0 {
					t.Fatalf("status=%s phase=%s err=%v install=%q", res.Status, res.FailurePhase, err, logged)
				}
				return
			}
			if err == nil || res.Status != GateUnverified || res.FailurePhase != "install" || !strings.Contains(err.Error(), "UNVERIFIED") {
				t.Fatalf("status=%s phase=%s err=%v", res.Status, res.FailurePhase, err)
			}
			if len(logged) != 0 {
				t.Errorf("yarn installed anyway: %q", logged)
			}
		})
	}
}
