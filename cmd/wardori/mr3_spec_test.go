package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Nguyenybin2015/wardori/internal/server"
)

func TestV25ServerScanIgnoresUntrustedExcludeAndScanners(t *testing.T) {
	dir := t.TempDir()
	cfgYAML := `version: 1
exclude: ["**"]
scanners: [checkov]
ignore:
  - path: "**"
    reason: "x"
`
	if err := os.WriteFile(filepath.Join(dir, ".wardori.yml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := serverScanConfig(dir, server.ScanRequest{Project: "app", Branch: "main"})
	if err != nil {
		t.Fatalf("serverScanConfig unexpected error: %v", err)
	}
	if !cfg.Untrusted {
		t.Errorf("cfg.Untrusted = false, want true")
	}
	if len(cfg.Exclude) != 0 {
		t.Errorf("cfg.Exclude = %v, want empty", cfg.Exclude)
	}
	if cfg.Policy == nil {
		t.Fatalf("cfg.Policy is nil")
	}
	if len(cfg.Policy.Exclude) != 0 {
		t.Errorf("cfg.Policy.Exclude = %v, want empty", cfg.Policy.Exclude)
	}
	if len(cfg.Extra) != 0 {
		t.Errorf("cfg.Extra = %v, want empty", cfg.Extra)
	}
	if len(cfg.Policy.Scanners) != 0 {
		t.Errorf("cfg.Policy.Scanners = %v, want empty", cfg.Policy.Scanners)
	}
	if len(cfg.Policy.Ignore) != 1 {
		t.Errorf("control: len(cfg.Policy.Ignore) = %d, want 1", len(cfg.Policy.Ignore))
	}
}
