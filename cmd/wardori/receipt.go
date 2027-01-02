package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/Nguyenybin2015/wardori/internal/model"
	"github.com/Nguyenybin2015/wardori/internal/receipt"
)

const maxReceiptFileBytes = 16 << 20

func receiptCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "receipt",
		Short: "Verify Wardori coverage receipts",
	}
	c.AddCommand(receiptVerifyCmd())
	return c
}

func receiptVerifyCmd() *cobra.Command {
	var dir, policyRef, format string
	c := &cobra.Command{
		Use:   "verify <receipt-file>",
		Short: "Recompute the 4 pinned digests and verify a coverage receipt",
		Long: "Recompute the 4 pinned digests (commit/diffHash, lockfiles, .wardori.yml, " +
			"and scanner/rules) against a directory and verify they match the in-toto coverage receipt. " +
			"Exits 0 on match, 1 on digest mismatch (stale or forged), and 2 on invalid or unreadable receipt.",
		Args: cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if format != "text" && format != "json" {
				return fmt.Errorf("unknown format %q (use text or json)", format)
			}
			receiptPath := args[0]
			data, err := readBoundedFile(receiptPath, maxReceiptFileBytes)
			if err != nil {
				return fmt.Errorf("read receipt: %w", err)
			}
			stmt, err := receipt.ParseStatement(data)
			if err != nil {
				return err
			}
			absDir, err := resolveDir(dir)
			if err != nil {
				return err
			}
			effectivePolicyRef := policyRef
			if effectivePolicyRef == "" {
				effectivePolicyRef = receipt.PolicyRefFromStatement(stmt)
			}
			inputs, err := receipt.Compute(c.Context(), absDir, nil, receipt.ComputeOptions{
				PolicyDir:   absDir,
				PolicyRef:   effectivePolicyRef,
				IgnorePaths: receiptIgnorePaths(absDir, receiptPath),
			})
			if err != nil {
				return fmt.Errorf("recompute digests: %w", err)
			}
			mismatches, err := receipt.Verify(stmt, inputs)
			if err != nil {
				return err
			}
			if format == "json" {
				res := map[string]any{
					"verified":   len(mismatches) == 0,
					"verdict":    stmt.Predicate.Verdict,
					"complete":   stmt.Predicate.Complete,
					"mismatches": mismatches,
				}
				if mismatches == nil {
					res["mismatches"] = []receipt.Mismatch{}
				}
				enc := json.NewEncoder(c.OutOrStdout())
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					return err
				}
			}
			if len(mismatches) > 0 {
				var parts []string
				for _, m := range mismatches {
					parts = append(parts, fmt.Sprintf("%s (receipt=%s current=%s)", m.Field, m.Want, m.Got))
				}
				return fmt.Errorf("%w: %s", errReceiptMismatch, strings.Join(parts, "; "))
			}
			if format == "text" {
				fmt.Fprintf(c.OutOrStdout(), "OK: coverage receipt verified (verdict=%s complete=%t)\n", stmt.Predicate.Verdict, stmt.Predicate.Complete)
			}
			return nil
		},
	}
	c.Flags().StringVar(&dir, "dir", ".", "directory to verify the receipt against")
	c.Flags().StringVar(&policyRef, "policy-ref", "", "override git ref used to hash .wardori.yml (default: recorded in receipt)")
	c.Flags().StringVarP(&format, "format", "f", "text", "output format: text, json")
	return c
}

func readBoundedFile(path string, maxSize int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxSize {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxSize)
	}
	return data, nil
}

func requestedKinds(kinds map[model.Kind]bool, targetType string) map[model.Kind]bool {
	if len(kinds) > 0 {
		return kinds
	}
	if targetType == "image" {
		return map[model.Kind]bool{
			model.KindContainer: true,
			model.KindLicense:   true,
		}
	}
	return map[model.Kind]bool{
		model.KindSCA:     true,
		model.KindCode:    true,
		model.KindIaC:     true,
		model.KindSecret:  true,
		model.KindLicense: true,
	}
}

func toModelReasons(rs []receipt.Reason) []model.ReceiptReason {
	out := make([]model.ReceiptReason, 0, len(rs))
	for _, r := range rs {
		out = append(out, model.ReceiptReason{Code: r.Code, Detail: r.Detail})
	}
	return out
}

func formatReceiptReasons(rs []receipt.Reason) string {
	if len(rs) == 0 {
		return "incomplete coverage"
	}
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		if r.Detail != "" {
			parts = append(parts, r.Code+": "+r.Detail)
		} else {
			parts = append(parts, r.Code)
		}
	}
	return strings.Join(parts, "; ")
}

func receiptIgnorePaths(targetDir string, paths ...string) []string {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return nil
	}
	if real, err := filepath.EvalSymlinks(absTarget); err == nil {
		absTarget = real
	}
	var out []string
	for _, p := range paths {
		if p == "" || p == "-" {
			continue
		}
		absPath, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		if realDir, err := filepath.EvalSymlinks(filepath.Dir(absPath)); err == nil {
			absPath = filepath.Join(realDir, filepath.Base(absPath))
		}
		rel, err := filepath.Rel(absTarget, absPath)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			continue
		}
		out = append(out, filepath.ToSlash(rel))
	}
	return out
}

func writeReceiptFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}
