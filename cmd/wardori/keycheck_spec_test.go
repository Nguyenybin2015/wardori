package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/server"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

func TestK1OnlyScanHasTheFlag(t *testing.T) {
	var with []string
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		if f := c.Flags().Lookup("check-keys"); f != nil {
			with = append(with, c.CommandPath())
			if f.DefValue != "false" {
				t.Errorf("%s: --check-keys is %q by default, want false", c.CommandPath(), f.DefValue)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(rootCmd())
	if !slices.Equal(with, []string{"wardori scan"}) {
		t.Errorf("commands with --check-keys: %q, want only wardori scan", with)
	}
}

// Offline, so that no key leaves the machine.
func TestK1FlagTurnsTheCheckOn(t *testing.T) {
	if _, _, err := tools.Find("gitleaks"); err != nil {
		t.Skip(err)
	}
	runs := func(args ...string) (out []model.ScannerRun) {
		t.Helper()
		c := scanCmd()
		var stdout, stderr bytes.Buffer
		c.SetOut(&stdout)
		c.SetErr(&stderr)
		c.SetContext(t.Context())
		c.SetArgs(append([]string{t.TempDir(), "--only", "secret", "--offline", "--format", "json"}, args...))
		if err := c.Execute(); err != nil {
			t.Fatalf("wardori scan %v: %v\n%s", args, err, stderr.String())
		}
		var r model.Report
		if err := json.Unmarshal(stdout.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		for _, s := range r.Scanners {
			if s.Name == "key-check" {
				out = append(out, s)
			}
		}
		return out
	}
	if got := runs(); len(got) != 0 {
		t.Errorf("without the flag: runs %+v, want none", got)
	}
	if got := runs("--check-keys"); len(got) != 1 || got[0].Status != "skipped" || got[0].Error != "offline" {
		t.Errorf("with the flag: runs %+v, want one that was skipped because of --offline", got)
	}
}

func TestK1RepositoryCannotTurnTheCheckOn(t *testing.T) {
	for _, text := range []string{"", "check_keys: true\n", "check-keys: true\n", "checkKeys: true\n", "scanners: [key-check]\n", "scanners: [check-keys]\n"} {
		dir := t.TempDir()
		putPolicy(t, dir, text)
		// Refusing the file is fine too.
		if cfg, err := scanConfig(dir, "directory", dir); err == nil && cfg.CheckKeys {
			t.Errorf("scanConfig: %q turns the check on", text)
		}
		if cfg, err := serverScanConfig(dir, server.ScanRequest{Project: "app"}); err == nil && cfg.CheckKeys {
			t.Errorf("serverScanConfig: %q turns the check on", text)
		}
	}
}

func TestK12ServerScansPassTheChoiceOn(t *testing.T) {
	for _, on := range []bool{true, false} {
		cfg, err := serverScanConfig(t.TempDir(), server.ScanRequest{Project: "app", CheckKeys: on})
		if err != nil {
			t.Fatal(err)
		}
		if cfg.CheckKeys != on {
			t.Errorf("ScanRequest.CheckKeys %t: Config.CheckKeys = %t", on, cfg.CheckKeys)
		}
	}
}

func TestK1ActionInput(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip(err)
	}
	action, step := loadAction(t) // the step also runs the scan
	in, ok := action.Inputs["check-keys"]
	if !ok || in.Default != "false" {
		t.Errorf("input check-keys: present %t, default %q, want false", ok, in.Default)
	}
	expr := regexp.MustCompile(`\$\{\{\s*(.*?)\s*\}\}`)
	for value, want := range map[string]bool{in.Default: false, "false": false, "": false, "true": true} {
		tmp := t.TempDir()
		log := filepath.Join(tmp, "args")
		fake := filepath.Join(tmp, "wardori")
		if err := os.WriteFile(fake, []byte("#!/bin/sh\n[ \"$1\" != scan ] || printf '%s\\n' \"$@\" > '"+log+"'\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", step.Run)
		cmd.Dir = tmp
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "RUNNER_TEMP=" + tmp,
			"GITHUB_OUTPUT=" + filepath.Join(tmp, "output"), "GITHUB_STEP_SUMMARY=" + filepath.Join(tmp, "summary")}
		for k, v := range step.Env {
			cmd.Env = append(cmd.Env, k+"="+expr.ReplaceAllStringFunc(v, func(s string) string {
				switch name := expr.FindStringSubmatch(s)[1]; name {
				case "inputs.check-keys":
					return value
				case "inputs.path":
					return "."
				default:
					return action.Inputs[strings.TrimPrefix(name, "inputs.")].Default
				}
			}))
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("check-keys %q: %v\n%s", value, err, out)
		}
		args, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Contains(strings.Split(string(args), "\n"), "--check-keys"); got != want {
			t.Errorf("check-keys %q: the scan gets --check-keys: %t, want %t", value, got, want)
		}
	}
}
