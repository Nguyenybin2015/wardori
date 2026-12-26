package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/engine"
	"github.com/Nguyenybin2015/wardori/internal/fix"
	"github.com/Nguyenybin2015/wardori/internal/mcp"
	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/tools"
)

func mcpCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "mcp",
		Short: "Run a local Model Context Protocol (MCP) server over stdio for AI coding agents",
		Long: "Run a read-only local MCP server over stdio so Claude Code, Cursor, Codex, " +
			"Gemini CLI and other MCP clients can scan directories, explain findings and " +
			"inspect upgrade plans without an account or API key.",
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			srv := buildMCPServer()
			return srv.Serve(c.Context(), c.InOrStdin(), c.OutOrStdout())
		},
	}
}

func buildMCPServer() *mcp.Server {
	srv := mcp.NewServer("wardori", versionString())

	srv.Register(mcp.Tool{
		Name: "wardori_scan",
		Description: "Scan a local directory for vulnerable dependencies (SCA), code issues (SAST), " +
			"infrastructure misconfigurations (IaC), secrets (redacted) and licence violations. " +
			"Returns findings ranked by 0-1000 priority score plus scanner completeness status.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"directory": map[string]any{"type": "string", "description": "Directory to scan (default: current working directory)"},
				"only": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string", "enum": []string{"sca", "code", "iac", "secret", "license"}},
					"description": "Limit scan to specific kinds (e.g. [\"secret\"] for a fast check)",
				},
				"offline":   map[string]any{"type": "boolean", "description": "Run without network access using cached databases"},
				"untrusted": map[string]any{"type": "boolean", "description": "Avoid contacting external hosts named in scanned files"},
				"deep":      map[string]any{"type": "boolean", "description": "Enable Go call-graph reachability (requires govulncheck)"},
				"limit":     map[string]any{"type": "integer", "description": "Maximum findings to return (default: 50, max: 200)"},
			},
		},
	}, handleMCPScan)

	srv.Register(mcp.Tool{
		Name: "wardori_explain",
		Description: "Explain a specific finding (by rule_id or fingerprint) or the top-ranked finding " +
			"from a saved Wardori JSON report or a live directory scan, including CVSS, EPSS, CISA KEV, " +
			"reachability, fix availability, aliases and remediation.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"report":      map[string]any{"type": "string", "description": "Path to a Wardori JSON report (faster than rescanning)"},
				"directory":   map[string]any{"type": "string", "description": "Directory to scan if report is omitted (default: .)"},
				"rule_id":     map[string]any{"type": "string", "description": "Filter by CVE, GHSA or rule ID (e.g. CVE-2024-1234)"},
				"fingerprint": map[string]any{"type": "string", "description": "Filter by exact finding fingerprint"},
			},
		},
	}, handleMCPExplain)

	srv.Register(mcp.Tool{
		Name: "wardori_fix_plan",
		Description: "Compute a read-only dependency upgrade plan (automatic and manual upgrades) " +
			"without modifying any files. To apply changes, ask the user before running `wardori fix --apply`.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"directory":   map[string]any{"type": "string", "description": "Directory to inspect (default: .)"},
				"report":      map[string]any{"type": "string", "description": "Optional existing Wardori JSON report to build the plan from"},
				"allow_major": map[string]any{"type": "boolean", "description": "Include major version upgrades in the plan"},
			},
		},
	}, handleMCPFixPlan)

	srv.Register(mcp.Tool{
		Name:        "wardori_tools_status",
		Description: "Check which underlying scanners (Trivy, OSV-Scanner, Opengrep, Gitleaks, Syft, optional Checkov/Grype/govulncheck) are installed and ready.",
		InputSchema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
	}, handleMCPToolsStatus)

	return srv
}

type mcpScanSummary struct {
	Project         string          `json:"project"`
	Target          string          `json:"target"`
	TotalFindings   int             `json:"totalFindings"`
	OpenFindings    int             `json:"openFindings"`
	PolicyViolated  bool            `json:"policyViolated"`
	ViolationsCount int             `json:"violationsCount"`
	Incomplete      bool            `json:"incomplete"`
	FailedScanners  []string        `json:"failedScanners,omitempty"`
	Warnings        []string        `json:"warnings,omitempty"`
	Truncated       bool            `json:"truncated,omitempty"`
	Findings        []model.Finding `json:"findings"`
}

func handleMCPScan(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Directory string   `json:"directory"`
		Only      []string `json:"only"`
		Offline   bool     `json:"offline"`
		Untrusted bool     `json:"untrusted"`
		Deep      bool     `json:"deep"`
		Limit     int      `json:"limit"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	dir := in.Directory
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	abs, err := resolveDir(dir)
	if err != nil {
		return nil, err
	}
	cfg, err := scanConfig(abs, "directory", abs)
	if err != nil {
		return nil, err
	}
	if cfg.Kinds, err = parseKinds(in.Only); err != nil {
		return nil, err
	}
	cfg.Offline = in.Offline
	cfg.Untrusted = in.Untrusted
	cfg.DeepReach = in.Deep
	describe(ctx, &cfg, scanFlags{})

	r, err := engine.Scan(ctx, cfg)
	if err != nil {
		return nil, err
	}

	limit := in.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}

	open := make([]model.Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		if !f.Ignored {
			open = append(open, f)
		}
	}
	truncated := false
	shown := open
	if len(shown) > limit {
		shown = shown[:limit]
		truncated = true
	}

	failed := failedScanners(r)
	warnings := partialScanners(r)
	violations := cfg.Policy.Violations(r.Findings)

	return mcpScanSummary{
		Project:         r.Project,
		Target:          r.Target,
		TotalFindings:   len(r.Findings),
		OpenFindings:    len(open),
		PolicyViolated:  len(violations) > 0,
		ViolationsCount: len(violations),
		Incomplete:      len(failed) > 0,
		FailedScanners:  failed,
		Warnings:        warnings,
		Truncated:       truncated,
		Findings:        shown,
	}, nil
}

func handleMCPExplain(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Report      string `json:"report"`
		Directory   string `json:"directory"`
		RuleID      string `json:"rule_id"`
		Fingerprint string `json:"fingerprint"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}

	var (
		r   *model.Report
		err error
	)
	if strings.TrimSpace(in.Report) != "" {
		r, err = readReport(in.Report)
		if err != nil {
			return nil, err
		}
	} else {
		dir := in.Directory
		if strings.TrimSpace(dir) == "" {
			dir = "."
		}
		abs, err := resolveDir(dir)
		if err != nil {
			return nil, err
		}
		cfg, err := scanConfig(abs, "directory", abs)
		if err != nil {
			return nil, err
		}
		describe(ctx, &cfg, scanFlags{})
		r, err = engine.Scan(ctx, cfg)
		if err != nil {
			return nil, err
		}
	}

	var matched []model.Finding
	for _, f := range r.Findings {
		if in.Fingerprint != "" {
			if f.Fingerprint == in.Fingerprint {
				matched = append(matched, f)
			}
			continue
		}
		if in.RuleID != "" {
			if strings.EqualFold(f.RuleID, in.RuleID) {
				matched = append(matched, f)
				continue
			}
			for _, a := range f.Aliases {
				if strings.EqualFold(a, in.RuleID) {
					matched = append(matched, f)
					break
				}
			}
			continue
		}
		if !f.Ignored {
			matched = append(matched, f)
			break
		}
	}

	if len(matched) == 0 {
		return map[string]any{
			"project": r.Project,
			"matched": 0,
			"message": "No matching findings found.",
		}, nil
	}
	return map[string]any{
		"project":  r.Project,
		"matched":  len(matched),
		"findings": matched,
	}, nil
}

func handleMCPFixPlan(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Directory  string `json:"directory"`
		Report     string `json:"report"`
		AllowMajor bool   `json:"allow_major"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	dir := in.Directory
	if strings.TrimSpace(dir) == "" {
		dir = "."
	}
	abs, err := resolveDir(dir)
	if err != nil {
		return nil, err
	}
	r, err := reportForFix(ctx, abs, in.Report)
	if err != nil {
		return nil, err
	}
	if failed := failedScanners(r); len(failed) > 0 {
		return nil, fmt.Errorf("scan incomplete, cannot build safe fix plan: %s", strings.Join(failed, "; "))
	}
	plan := fix.BuildPlan(r, in.AllowMajor)
	return map[string]any{
		"project":   r.Project,
		"readOnly":  true,
		"automatic": plan.Upgrades,
		"manual":    plan.Manual,
		"warnings":  partialScanners(r),
		"note":      "This plan is read-only. Ask the user before running `wardori fix --apply`.",
	}, nil
}

func handleMCPToolsStatus(_ context.Context, _ json.RawMessage) (any, error) {
	type toolStatus struct {
		Name     string `json:"name"`
		Pinned   string `json:"pinned"`
		License  string `json:"license"`
		Optional bool   `json:"optional"`
		Ready    bool   `json:"ready"`
		Path     string `json:"path,omitempty"`
		FromPATH bool   `json:"fromPath,omitempty"`
	}
	var out []toolStatus
	for _, t := range tools.All() {
		path, pinned, err := tools.Find(t.Name)
		out = append(out, toolStatus{
			Name:     t.Name,
			Pinned:   t.Version,
			License:  t.License,
			Optional: t.Optional,
			Ready:    err == nil,
			Path:     path,
			FromPATH: err == nil && !pinned,
		})
	}
	for _, name := range []string{"checkov", "govulncheck"} {
		path, _, err := tools.Find(name)
		out = append(out, toolStatus{
			Name:     name,
			Optional: true,
			Ready:    err == nil,
			Path:     path,
		})
	}
	return map[string]any{"tools": out}, nil
}
