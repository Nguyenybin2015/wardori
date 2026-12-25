package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Nguyenybin2015/wardori/internal/model"
)

func runCheckov(ctx context.Context, j *job) error {
	// Checkov merges a config file from the scanned directory into its options
	// and has no switch to turn that off.
	for _, name := range []string{".checkov.yaml", ".checkov.yml"} {
		if _, err := os.Lstat(filepath.Join(j.opts.Target, name)); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("the target has a %s, which could hide findings; remove it and use .wardori.yml", name)
		}
	}
	args := []string{
		"--directory", j.opts.Target, "--output", "json", "--compact", "--quiet", "--soft-fail",
		"--skip-download", "--skip-framework", "secrets", "sca_package", "sca_image", "--download-external-modules", "false",
	}
	// No --skip-path: checkov 3.4 joins its values into a broken expression that
	// crashes the run or skips unrelated modules. Results are filtered instead.
	out, err := j.exec(ctx, noNetwork, args...)
	if err != nil {
		return err
	}
	if out.code != 0 {
		return j.failExit(out)
	}
	b, err := os.ReadFile(out.stdout)
	if err != nil {
		return err
	}
	return j.parseCheckov(b)
}

type checkovReport struct {
	Results struct {
		Failed []struct {
			ID        string `json:"check_id"`
			Name      string `json:"check_name"`
			File      string `json:"file_path"`
			Lines     []int  `json:"file_line_range"`
			Resource  string
			Severity  string
			Guideline string
		} `json:"failed_checks"`
	}
	Summary struct {
		ParsingErrors int `json:"parsing_errors"`
	}
}

// parseCheckov handles a list with one report per framework, a single report,
// or a bare summary when there was nothing to check.
func (j *job) parseCheckov(b []byte) error {
	if b = bytes.TrimSpace(b); len(b) == 0 {
		return errors.New("scanner wrote no report")
	}
	if b[0] != '[' {
		b = slices.Concat([]byte("["), b, []byte("]"))
	}
	var reports []checkovReport
	if err := json.Unmarshal(b, &reports); err != nil {
		return fmt.Errorf("unexpected scanner output: %w", err)
	}
	broken := 0
	for _, r := range reports {
		broken += r.Summary.ParsingErrors
		for _, c := range r.Results.Failed {
			if globs(thirdParty).match(j.rel(c.File)) {
				continue
			}
			f := model.Finding{
				Kind: model.KindIaC, RuleID: c.ID, Title: c.Name, References: []string{c.Guideline},
				Severity: severity(c.Severity), Location: model.Location{File: j.rel(c.File), Resource: strings.TrimPrefix(c.Resource, "/")},
			}
			if f.Severity == model.Unknown { // only rated by the commercial platform
				f.Severity = model.Medium
			}
			if len(c.Lines) == 2 {
				f.Location.StartLine, f.Location.EndLine = c.Lines[0], c.Lines[1]
			}
			j.findings = append(j.findings, f)
		}
	}
	if broken > 0 {
		j.note = fmt.Sprintf("%d file(s) not fully analysed", broken)
	}
	return nil
}
