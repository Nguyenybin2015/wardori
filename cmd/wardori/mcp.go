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
	"github.com/Nguyenybin2015/wardori/internal/receipt"
	"github.com/Nguyenybin2015/wardori/internal/report"
	"github.com/Nguyenybin2015/wardori/internal/scanner"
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

	srv.Register(mcp.Tool{
		Name: "wardori_diff",
		Description: "Compare a baseline Wardori JSON report against a head JSON report (or a live directory scan) " +
			"and return only newly introduced and fixed findings so the agent can focus strictly on PR regressions.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"base_report"},
			"properties": map[string]any{
				"base_report": map[string]any{"type": "string", "description": "Path to the baseline Wardori JSON report (e.g. from main)"},
				"head_report": map[string]any{"type": "string", "description": "Optional path to the head Wardori JSON report; if omitted, scans directory live"},
				"directory":   map[string]any{"type": "string", "description": "Directory to scan when head_report is omitted (default: .)"},
				"only": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string", "enum": []string{"sca", "code", "iac", "secret", "license"}},
					"description": "Limit live scan kinds when head_report is omitted",
				},
				"offline": map[string]any{"type": "boolean", "description": "Run live scan offline when head_report is omitted"},
				"limit":   map[string]any{"type": "integer", "description": "Maximum added/fixed findings to return (default: 50, max: 200)"},
			},
		},
	}, handleMCPDiff)

	srv.Register(mcp.Tool{
		Name: "wardori_container_scan",
		Description: "Scan a container image reference (e.g. nginx:1.25 or ghcr.io/org/app:v1.0.0) and return " +
			"0-1000 priority-ranked vulnerabilities with fix versions and scanner completeness status.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"image"},
			"properties": map[string]any{
				"image":   map[string]any{"type": "string", "description": "Container image reference to scan (must not start with '-')"},
				"offline": map[string]any{"type": "boolean", "description": "Run without network access using cached databases"},
				"with": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string", "enum": []string{"grype"}},
					"description": "Optional extra image scanners to include (e.g. [\"grype\"])",
				},
				"limit": map[string]any{"type": "integer", "description": "Maximum findings to return (default: 50, max: 200)"},
			},
		},
	}, handleMCPContainerScan)

	srv.Register(mcp.Tool{
		Name: "wardori_verify",
		Description: "Fast, fail-closed verification of files changed since the branch left the default branch, committed or not (or since base) " +
			"with optional baseline diffing. Reads .wardori.yml from that commit so edits " +
			"cannot relax the policy. Returns token-minimal findings (file, line, ruleId, severity, score, gate, " +
			"reachability, why, exactFix) and sets incomplete=true if any scanner fails or a lockfile is missing.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"directory": map[string]any{"type": "string", "description": "Directory to verify (default: current working directory)"},
				"base":      map[string]any{"type": "string", "description": "Git ref to diff against (default: where HEAD left the default branch)"},
				"baseline":  map[string]any{"type": "string", "description": "Optional path to a baseline Wardori JSON report"},
				"only": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string", "enum": []string{"sca", "code", "iac", "secret", "license"}},
					"description": "Limit verification to specific kinds",
				},
				"fast":      map[string]any{"type": "boolean", "description": "Check the code of each changed file by itself: much faster in large repositories, but misses flaws across files. Finish with a check without it"},
				"offline":   map[string]any{"type": "boolean", "description": "Run without network access using cached databases"},
				"untrusted": map[string]any{"type": "boolean", "description": "Avoid contacting external hosts named in scanned files"},
				"limit":     map[string]any{"type": "integer", "description": "Maximum findings to return (default: 50, max: 200)"},
			},
		},
	}, handleMCPVerify)

	srv.Register(mcp.Tool{
		Name: "wardori_admit",
		Description: "Check packages BEFORE installing them (npm, pip, go get, cargo add). Returns ALLOW, WARN, " +
			"BLOCK or UNKNOWN for each: invented names, lookalikes of popular packages, very new or unused " +
			"packages and install scripts. Do not install on BLOCK or UNKNOWN; ask the user on WARN. The " +
			"result holds no text written by package authors. Installs nothing.",
		InputSchema: map[string]any{
			"type":     "object",
			"required": []string{"ecosystem", "packages"},
			"properties": map[string]any{
				"ecosystem": map[string]any{"type": "string", "enum": []string{"npm", "pypi", "go", "cargo"}},
				"packages": map[string]any{
					"type":     "array",
					"minItems": 1,
					"maxItems": maxAdmitPackages,
					"items": map[string]any{
						"type":     "object",
						"required": []string{"name"},
						"properties": map[string]any{
							"name":    map[string]any{"type": "string", "description": "Package or module name"},
							"version": map[string]any{"type": "string", "description": "Exact version, if one will be installed"},
						},
					},
				},
				"strict":  map[string]any{"type": "boolean", "description": "Block what would only be warned about"},
				"offline": map[string]any{"type": "boolean", "description": "Use only cached answers"},
			},
		},
	}, handleMCPAdmit)

	return srv
}

type mcpScanSummary struct {
	Project         string             `json:"project"`
	Target          string             `json:"target"`
	TotalFindings   int                `json:"totalFindings"`
	OpenFindings    int                `json:"openFindings"`
	PolicyViolated  bool               `json:"policyViolated"`
	ViolationsCount int                `json:"violationsCount"`
	Incomplete      bool               `json:"incomplete"`
	Receipt         *model.ReceiptInfo `json:"receipt,omitempty"`
	FailedScanners  []string           `json:"failedScanners,omitempty"`
	Warnings        []string           `json:"warnings,omitempty"`
	Truncated       bool               `json:"truncated,omitempty"`
	Findings        []model.Finding    `json:"findings"`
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

	cov, covErr := scanner.Cover(ctx, cfg.Options)
	var extraReasons []receipt.Reason
	if covErr != nil {
		extraReasons = append(extraReasons, receipt.Reason{
			Code:   receipt.ReasonUnreadable,
			Detail: "coverage walk failed",
		})
	}
	dec := receipt.Decide(r, cov, len(violations), receipt.DecideOptions{
		Requested:    requestedKinds(cfg.Kinds, "directory"),
		ExtraReasons: extraReasons,
	})

	return mcpScanSummary{
		Project:         r.Project,
		Target:          r.Target,
		TotalFindings:   len(r.Findings),
		OpenFindings:    len(open),
		PolicyViolated:  len(violations) > 0,
		ViolationsCount: len(violations),
		Incomplete:      !dec.Complete,
		Receipt: &model.ReceiptInfo{
			Verdict:  string(dec.Verdict),
			ExitCode: dec.Verdict.ExitCode(),
			Complete: dec.Complete,
			Reasons:  toModelReasons(dec.Reasons),
		},
		FailedScanners: failed,
		Warnings:       warnings,
		Truncated:      truncated,
		Findings:       shown,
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
	plan := fix.FilterAvailableTools(fix.BuildPlan(r, in.AllowMajor))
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

func clampMCPLimit(limit int) int {
	if limit <= 0 {
		return 50
	}
	if limit > 200 {
		return 200
	}
	return limit
}

type mcpDiffSummary struct {
	Project        string          `json:"project"`
	BaseTarget     string          `json:"baseTarget"`
	HeadTarget     string          `json:"headTarget"`
	AddedCount     int             `json:"addedCount"`
	FixedCount     int             `json:"fixedCount"`
	KnownCount     int             `json:"knownCount"`
	Incomplete     bool            `json:"incomplete"`
	FailedScanners []string        `json:"failedScanners,omitempty"`
	Warnings       []string        `json:"warnings,omitempty"`
	Truncated      bool            `json:"truncated,omitempty"`
	Added          []model.Finding `json:"added"`
	Fixed          []model.Finding `json:"fixed"`
}

func handleMCPDiff(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		BaseReport string   `json:"base_report"`
		HeadReport string   `json:"head_report"`
		Directory  string   `json:"directory"`
		Only       []string `json:"only"`
		Offline    bool     `json:"offline"`
		Limit      int      `json:"limit"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	if strings.TrimSpace(in.BaseReport) == "" {
		return nil, fmt.Errorf("base_report is required")
	}
	base, err := readReport(in.BaseReport)
	if err != nil {
		return nil, err
	}

	var head *model.Report
	if strings.TrimSpace(in.HeadReport) != "" {
		head, err = readReport(in.HeadReport)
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
		if cfg.Kinds, err = parseKinds(in.Only); err != nil {
			return nil, err
		}
		cfg.Offline = in.Offline
		describe(ctx, &cfg, scanFlags{})
		head, err = engine.Scan(ctx, cfg)
		if err != nil {
			return nil, err
		}
	}

	added, fixed := engine.Diff(base, head)
	limit := clampMCPLimit(in.Limit)
	truncated := false
	shownAdded := added
	if len(shownAdded) > limit {
		shownAdded = shownAdded[:limit]
		truncated = true
	}
	shownFixed := fixed
	if len(shownFixed) > limit {
		shownFixed = shownFixed[:limit]
		truncated = true
	}
	failed := failedScanners(head)

	return mcpDiffSummary{
		Project:        head.Project,
		BaseTarget:     base.Target,
		HeadTarget:     head.Target,
		AddedCount:     len(added),
		FixedCount:     len(fixed),
		KnownCount:     openCount(head) - len(added),
		Incomplete:     len(failed) > 0,
		FailedScanners: failed,
		Warnings:       partialScanners(head),
		Truncated:      truncated,
		Added:          shownAdded,
		Fixed:          shownFixed,
	}, nil
}

func handleMCPContainerScan(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Image   string   `json:"image"`
		Offline bool     `json:"offline"`
		With    []string `json:"with"`
		Limit   int      `json:"limit"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, fmt.Errorf("invalid arguments: %w", err)
	}
	image := strings.TrimSpace(in.Image)
	if image == "" || strings.HasPrefix(image, "-") {
		return nil, fmt.Errorf("invalid image reference %q", in.Image)
	}
	cfg, err := scanConfig(image, "image", "")
	if err != nil {
		return nil, err
	}
	for _, w := range in.With {
		if w != "grype" {
			return nil, fmt.Errorf("unknown opt-in container scanner %q (supported: grype)", w)
		}
		cfg.Extra[w] = true
	}
	cfg.Offline = in.Offline
	describe(ctx, &cfg, scanFlags{})

	r, err := engine.Scan(ctx, cfg)
	if err != nil {
		return nil, err
	}

	limit := clampMCPLimit(in.Limit)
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
		Warnings:        partialScanners(r),
		Truncated:       truncated,
		Findings:        shown,
	}, nil
}

type mcpVerifyResult struct {
	Project         string                `json:"project"`
	BaseRef         string                `json:"baseRef"`
	ChangedFiles    []string              `json:"changedFiles"`
	Status          string                `json:"status"`
	Incomplete      bool                  `json:"incomplete"`
	FailedScanners  []string              `json:"failedScanners,omitempty"`
	CoverageGaps    []string              `json:"coverageGaps,omitempty"`
	PolicyViolated  bool                  `json:"policyViolated"`
	ViolationsCount int                   `json:"violationsCount"`
	NewFindings     int                   `json:"newFindings"`
	KnownCount      int                   `json:"knownCount,omitempty"`
	Truncated       bool                  `json:"truncated,omitempty"`
	Notes           []string              `json:"notes,omitempty"`
	Findings        []report.AgentFinding `json:"findings"`
}

func handleMCPVerify(ctx context.Context, raw json.RawMessage) (any, error) {
	var in struct {
		Directory string   `json:"directory"`
		Base      string   `json:"base"`
		Baseline  string   `json:"baseline"`
		Only      []string `json:"only"`
		Fast      bool     `json:"fast"`
		Offline   bool     `json:"offline"`
		Untrusted bool     `json:"untrusted"`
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
	limit := clampMCPLimit(in.Limit)
	outcome, err := executeVerify(ctx, abs, verifyFlags{
		base:      in.Base,
		baseline:  in.Baseline,
		only:      in.Only,
		fast:      in.Fast,
		offline:   in.Offline,
		untrusted: in.Untrusted,
		jobs:      4,
		limit:     limit,
	})
	if err != nil {
		return nil, err
	}
	ar := report.BuildAgentReport(outcome.FilteredReport, report.Options{Limit: limit, Known: outcome.Known, Passes: outcome.Passes})
	status := "clean"
	switch {
	case outcome.Incomplete:
		status = "incomplete"
	case len(outcome.Violations) > 0:
		status = "violations"
	case len(ar.Findings) > 0:
		status = "findings"
	}
	changed := outcome.ChangedFiles
	if changed == nil {
		changed = []string{}
	}
	return mcpVerifyResult{
		Project:         outcome.Project,
		BaseRef:         outcome.BaseRef,
		ChangedFiles:    changed,
		Status:          status,
		Incomplete:      outcome.Incomplete,
		FailedScanners:  outcome.FailedScanners,
		CoverageGaps:    outcome.CoverageGaps,
		PolicyViolated:  len(outcome.Violations) > 0,
		ViolationsCount: len(outcome.Violations),
		NewFindings:     openCount(outcome.FilteredReport),
		KnownCount:      outcome.Known,
		Truncated:       ar.Truncated,
		Notes:           ar.Notes,
		Findings:        ar.Findings,
	}, nil
}
