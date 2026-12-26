package fix

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestF23_NPMMultiVersionSameMajorPartialFailure(t *testing.T) {
	writeFakeNPM := func(t *testing.T, beforeA, beforeB, afterA, afterB string, u1, u2 Upgrade) (dir, callsLog string) {
		t.Helper()
		dir = t.TempDir()
		write(t, dir, map[string]string{
			"package.json": `{"dependencies":{"a":"1.0.0","b":"1.0.0"}}`,
			"package-lock.json": fmt.Sprintf(
				`{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/foo":{"version":%q},"node_modules/b":{"version":"1.0.0"},"node_modules/b/node_modules/foo":{"version":%q}}}`,
				beforeA, beforeB,
			),
		})
		bin := t.TempDir()
		callsLog = filepath.Join(t.TempDir(), "calls.log")
		ov1 := fmt.Sprintf("%s@%s || %s", u1.Name, u1.From, u1.To)
		ov2 := fmt.Sprintf("%s@%s || %s", u2.Name, u2.From, u2.To)
		script := "#!/bin/sh\n" +
			"echo \"$*\" >> '" + callsLog + "'\n" +
			"a_ver='" + beforeA + "'\n" +
			"b_ver='" + beforeB + "'\n" +
			"grep -Fq '" + ov1 + "' package.json && a_ver='" + afterA + "'\n" +
			"grep -Fq '" + ov2 + "' package.json && b_ver='" + afterB + "'\n" +
			"cat > package-lock.json <<EOF\n" +
			"{\"lockfileVersion\":3,\"packages\":{\"\":{},\"node_modules/a\":{\"version\":\"1.0.0\"},\"node_modules/a/node_modules/foo\":{\"version\":\"$a_ver\"},\"node_modules/b\":{\"version\":\"1.0.0\"},\"node_modules/b/node_modules/foo\":{\"version\":\"$b_ver\"}}}\n" +
			"EOF\n"
		if err := os.WriteFile(filepath.Join(bin, "npm"), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		return dir, callsLog
	}

	readCalls := func(t *testing.T, callsLog string) []string {
		t.Helper()
		data, err := os.ReadFile(callsLog)
		if err != nil {
			t.Fatal(err)
		}
		trimmed := strings.TrimSpace(string(data))
		if trimmed == "" {
			return nil
		}
		return strings.Split(trimmed, "\n")
	}

	for _, tc := range []struct {
		name             string
		beforeA, beforeB string
		afterA, afterB   string
		u1, u2           Upgrade
		wantFail         *Upgrade
		wantCalls        int
	}{
		{
			name:    "same minor partial bump 1.2.0 to 1.2.1 fails 1.2.0->1.2.3",
			beforeA: "1.0.0", beforeB: "1.2.0",
			afterA: "1.0.2", afterB: "1.2.1",
			u1:       Upgrade{Ecosystem: "npm", Name: "foo", From: "1.0.0", To: "1.0.2", File: "package-lock.json"},
			u2:       Upgrade{Ecosystem: "npm", Name: "foo", From: "1.2.0", To: "1.2.3", File: "package-lock.json"},
			wantFail: &Upgrade{Ecosystem: "npm", Name: "foo", From: "1.2.0", To: "1.2.3", File: "package-lock.json"},
		},
		{
			name:    "lower minor 1.1.9 fails 1.2.0->1.2.3",
			beforeA: "1.0.0", beforeB: "1.2.0",
			afterA: "1.0.2", afterB: "1.1.9",
			u1:       Upgrade{Ecosystem: "npm", Name: "foo", From: "1.0.0", To: "1.0.2", File: "package-lock.json"},
			u2:       Upgrade{Ecosystem: "npm", Name: "foo", From: "1.2.0", To: "1.2.3", File: "package-lock.json"},
			wantFail: &Upgrade{Ecosystem: "npm", Name: "foo", From: "1.2.0", To: "1.2.3", File: "package-lock.json"},
		},
		{
			name:    "same minor 1.0.3 to 1.0.4 fails 1.0.3->1.0.5",
			beforeA: "1.0.0", beforeB: "1.0.3",
			afterA: "1.0.2", afterB: "1.0.4",
			u1:       Upgrade{Ecosystem: "npm", Name: "foo", From: "1.0.0", To: "1.0.2", File: "package-lock.json"},
			u2:       Upgrade{Ecosystem: "npm", Name: "foo", From: "1.0.3", To: "1.0.5", File: "package-lock.json"},
			wantFail: &Upgrade{Ecosystem: "npm", Name: "foo", From: "1.0.3", To: "1.0.5", File: "package-lock.json"},
		},
		{
			name:    "positive control both versions resolved in single npm call",
			beforeA: "1.0.0", beforeB: "1.2.0",
			afterA: "1.0.2", afterB: "1.2.3",
			u1:        Upgrade{Ecosystem: "npm", Name: "foo", From: "1.0.0", To: "1.0.2", File: "package-lock.json"},
			u2:        Upgrade{Ecosystem: "npm", Name: "foo", From: "1.2.0", To: "1.2.3", File: "package-lock.json"},
			wantCalls: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, callsLog := writeFakeNPM(t, tc.beforeA, tc.beforeB, tc.afterA, tc.afterB, tc.u1, tc.u2)
			_, err := Apply(context.Background(), dir, Plan{Upgrades: []Upgrade{tc.u1, tc.u2}})
			calls := readCalls(t, callsLog)

			if tc.wantFail == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v (npm calls=%d)", err, len(calls))
				}
				if len(calls) != tc.wantCalls {
					t.Errorf("expected %d npm invocation(s), got %d: %v", tc.wantCalls, len(calls), calls)
				}
				return
			}

			wantMsg := fmt.Sprintf("%s %s -> %s", tc.wantFail.Name, tc.wantFail.From, tc.wantFail.To)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil (npm calls=%d)", wantMsg, len(calls))
			}
			failed := Failed(err)
			found := slices.ContainsFunc(failed, func(u Upgrade) bool {
				return u.Name == tc.wantFail.Name && u.From == tc.wantFail.From && u.To == tc.wantFail.To
			})
			if !found {
				t.Errorf("Failed(err) = %+v, want it to contain %s", failed, wantMsg)
			}
			if !strings.Contains(err.Error(), wantMsg) {
				t.Errorf("error = %q, want it to contain %q", err.Error(), wantMsg)
			}
		})
	}
}
